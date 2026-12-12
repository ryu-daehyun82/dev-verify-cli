"""Three-valued gate, immutable observations, and content-bound approval."""

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .hashing import SymlinkEscapeError, compute_tree_hash, sha256_canonical
from .patch_guard import GuardResult, check_patch_guard
from .risk import RiskAssessment, assess_risk, classify_paths
from .runner import PytestRunResult, run_pytest_oracle
from .store import VerifyStore, identifier, now, oracle_fingerprint


@dataclass(frozen=True)
class GateEvaluation:
    decision: str
    reason_codes: list[str]
    violated: list[str]
    missing: list[str]


@dataclass(frozen=True)
class ApprovalVerification:
    valid: bool
    reason_codes: list[str]
    approval_id: str


def evaluate_gate(*, risk: RiskAssessment, guard: GuardResult, run: PytestRunResult,
                  candidate_tree_hash: str, current_tree_hash: str, oracle_hash: str,
                  current_oracle_hash: str, store: VerifyStore | None = None,
                  change_id: str | None = None, gate_phase: str = "RUNTIME",
                  wrapper_reported_ok: bool = False) -> GateEvaluation:
    violated = list(guard.violations)
    missing = []
    if not guard.passed and not violated:
        violated.append("PATCH_GUARD_FAILED")
    if run.failed_count > 0:
        violated.append("REQUIREMENT_VIOLATION")
    previous = store.observations(change_id, gate_phase, candidate_tree_hash, oracle_hash) if store else []
    if any(row["failed_count"] > 0 or row["prior_fail"] for row in previous):
        violated.append("PRIOR_FAILURE_UNRESOLVED")
    if candidate_tree_hash != current_tree_hash or oracle_hash != current_oracle_hash:
        missing.append("STALE_EVIDENCE")
    if risk.escalated:
        missing.append("PLAN_ESCALATED")
    if run.execution_status != "COMPLETED":
        missing.append("EXECUTION_INCOMPLETE")
    static_r0 = (risk.effective_risk == "R0" and
                 classify_paths(risk.changed_paths)[0] == "R0" and guard.passed)
    if not static_r0:
        if run.collected_count == 0:
            missing.append("NO_REQUIRED_CHECKS_EXECUTED")
        if run.skipped_count > 0:
            missing.append("REQUIRED_CHECK_SKIPPED")
    if any(row["prior_hold"] for row in previous):
        missing.append("PRIOR_HOLD_UNRESOLVED")
    # Even a malformed manually supplied observation cannot get PASS.
    if (min(run.collected_count, run.passed_count, run.failed_count, run.skipped_count) < 0 or
            run.passed_count + run.failed_count + run.skipped_count != run.collected_count or
            (run.raw_exit_code not in (0, 1, 5) and run.execution_status == "COMPLETED") or
            (run.raw_exit_code == 1 and run.failed_count == 0)):
        missing.append("EXECUTION_INCOMPLETE")
    violated, missing = sorted(set(violated)), sorted(set(missing))
    decision = "FAIL" if violated else "HOLD" if missing else "PASS"
    return GateEvaluation(decision, violated + missing, violated, missing)


def verify_change(store: VerifyStore, change_id: str, *, gate_phase: str = "RUNTIME",
                  python_exe: str | None = None, wrapper_reported_ok: bool = False,
                  candidate_hash_override: str | None = None,
                  oracle_hash_override: str | None = None) -> dict:
    if gate_phase not in ("PREFLIGHT", "RUNTIME"):
        raise ValueError("invalid gate phase")
    change = store.get_change(change_id)
    snapshot = store.get_snapshot(change["snapshot_id"])
    oracle = store.latest_oracle(change_id)
    tests = json.loads(oracle["test_paths_json"])
    guard = check_patch_guard(store.repo_root, json.loads(snapshot["manifest_json"]),
                              json.loads(change["allowed_paths_json"]),
                              json.loads(change["protected_paths_json"]), tests)
    candidate = candidate_hash_override if candidate_hash_override is not None else guard.current_tree_hash
    frozen = oracle_hash_override if oracle_hash_override is not None else oracle["oracle_hash"]
    risk = assess_risk(change["initial_risk_class"], guard.changed_paths)
    if not guard.passed:
        # Do not execute tests from a forbidden tree.
        result = PytestRunResult("ERROR", stderr="patch guard blocked execution")
    else:
        result = run_pytest_oracle(store.repo_root, tests, python_exe=python_exe)
    try:
        after_guard = check_patch_guard(store.repo_root, json.loads(snapshot["manifest_json"]),
                                        json.loads(change["allowed_paths_json"]),
                                        json.loads(change["protected_paths_json"]), tests)
        current_tree = after_guard.current_tree_hash
        current_oracle = oracle_fingerprint(store.repo_root, tests)
        guard = GuardResult(guard.passed and after_guard.passed,
                            sorted(set(guard.violations + after_guard.violations)),
                            sorted(set(guard.changed_paths + after_guard.changed_paths)),
                            current_tree, {"before": guard.details, "after": after_guard.details})
        risk = assess_risk(change["initial_risk_class"], guard.changed_paths)
    except SymlinkEscapeError:
        current_tree, current_oracle = "", ""
        guard = GuardResult(False, sorted(set(guard.violations + ["SYMLINK_ESCAPE"])),
                            guard.changed_paths, details=guard.details)
    # Serialize the history lookup and both ledger inserts so concurrent reruns
    # cannot conceal an earlier observation.
    with store.conn:
        store.conn.execute("BEGIN IMMEDIATE")
        evaluation = evaluate_gate(risk=risk, guard=guard, run=result,
            candidate_tree_hash=candidate, current_tree_hash=current_tree,
            oracle_hash=frozen, current_oracle_hash=current_oracle,
            store=store, change_id=change_id, gate_phase=gate_phase,
            wrapper_reported_ok=wrapper_reported_ok)
        record = store.add_run(change_id=change_id, gate_phase=gate_phase,
            candidate_tree_hash=candidate, oracle_hash=frozen, result=result,
            wrapper_reported_ok=wrapper_reported_ok,
            details={"guard": asdict(guard), "risk": asdict(risk),
                     "current_tree_hash": current_tree, "current_oracle_hash": current_oracle},
            commit=False)
        decision = store.add_gate_decision(record, evaluation, commit=False)
        store.conn.execute("UPDATE changes SET current_risk_class=?, status=?, updated_at=? WHERE change_id=?",
                           (risk.effective_risk, evaluation.decision, now(), change_id))
    return {**asdict(evaluation), "run_id": record["run_id"],
            "decision_id": decision["decision_id"], "candidate_tree_hash": candidate,
            "oracle_hash": frozen, "evidence_hash": record["evidence_hash"],
            "risk": asdict(risk), "guard": asdict(guard), "run": result.to_dict()}


def _latest_runtime(store: VerifyStore, change_id: str) -> tuple[dict, dict]:
    store.get_change(change_id)
    run = store.conn.execute("SELECT * FROM runs WHERE change_id=? AND gate_phase='RUNTIME' ORDER BY rowid DESC LIMIT 1",
                             (change_id,)).fetchone()
    decision = store.conn.execute("SELECT * FROM gate_decisions WHERE change_id=? AND gate_phase='RUNTIME' ORDER BY rowid DESC LIMIT 1",
                                  (change_id,)).fetchone()
    if run is None or decision is None or decision["run_id"] != run["run_id"]:
        raise PermissionError("APPROVAL_REJECTED: latest runtime observation has no decision")
    return dict(run), dict(decision)


def _intact_evidence(run: dict) -> bool:
    payload = json.loads(run["details_json"])
    fields = ("execution_status", "collected_count", "passed_count", "failed_count",
              "skipped_count", "raw_exit_code")
    return (sha256_canonical(payload) == run["evidence_hash"] and
            all(payload.get(field) == run[field] for field in fields))


def _approval_identity(store: VerifyStore, change_id: str, run: dict) -> tuple[str, str, str]:
    oracle = store.latest_oracle(change_id)
    current_tree, _ = compute_tree_hash(store.repo_root)
    current_oracle = oracle_fingerprint(store.repo_root, json.loads(oracle["test_paths_json"]))
    if (current_tree != run["candidate_tree_hash"] or
            current_oracle != oracle["oracle_hash"] or oracle["oracle_hash"] != run["oracle_hash"] or
            not _intact_evidence(run)):
        raise PermissionError("APPROVAL_REJECTED: stale candidate, oracle, or evidence")
    return current_tree, current_oracle, run["evidence_hash"]


def approve_change(store: VerifyStore, change_id: str, approver: str, scope: str = "change") -> dict:
    if not approver.strip():
        raise ValueError("approver cannot be empty")
    with store.conn:
        store.conn.execute("BEGIN IMMEDIATE")
        run, decision = _latest_runtime(store, change_id)
        if decision["decision"] != "PASS":
            raise PermissionError("APPROVAL_REJECTED: latest RUNTIME gate must PASS")
        tree, oracle, evidence = _approval_identity(store, change_id, run)
        history = store.observations(change_id, "RUNTIME", tree, oracle)
        if any(item["failed_count"] or item["prior_fail"] or item["prior_hold"] for item in history):
            raise PermissionError("APPROVAL_REJECTED: unresolved observation")
        record = dict(approval_id=identifier(), change_id=change_id,
                      decision_id=decision["decision_id"], candidate_tree_hash=tree,
                      oracle_hash=oracle, evidence_hash=evidence, approver=approver,
                      scope=scope, approved_at=now())
        store._insert("approvals", record)
    return record


def verify_approval(store: VerifyStore, change_id: str, approval_id: str) -> ApprovalVerification:
    approval = store._get("approvals", "approval_id", approval_id)
    reasons = []
    if approval["change_id"] != change_id:
        reasons.append("APPROVAL_CHANGE_MISMATCH")
    try:
        run, decision = _latest_runtime(store, change_id)
        tree, oracle, evidence = _approval_identity(store, change_id, run)
        if decision["decision"] != "PASS" or decision["decision_id"] != approval["decision_id"]:
            reasons.append("APPROVAL_DECISION_CHANGED")
        if tree != approval["candidate_tree_hash"]:
            reasons.append("CANDIDATE_HASH_MISMATCH")
        if oracle != approval["oracle_hash"]:
            reasons.append("ORACLE_HASH_MISMATCH")
        if evidence != approval["evidence_hash"]:
            reasons.append("EVIDENCE_HASH_MISMATCH")
    except (PermissionError, SymlinkEscapeError, ValueError, OSError):
        reasons.append("STALE_APPROVAL")
    return ApprovalVerification(not reasons, sorted(set(reasons)), approval_id)
