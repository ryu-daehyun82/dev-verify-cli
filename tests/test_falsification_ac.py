"""Executable counterexamples: real trees, SQLite triggers and pytest processes."""

import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from dev_verify.gate import (GateEvaluation, approve_change, evaluate_gate,
                             verify_approval, verify_change)
from dev_verify.hashing import (SymlinkEscapeError, canonical_json, compute_tree_hash,
                                sha256_bytes, sha256_canonical, sha256_text)
from dev_verify.patch_guard import GuardResult, check_patch_guard
from dev_verify.risk import assess_risk, classify_paths
from dev_verify.runner import parse_junit, run_pytest_oracle
from dev_verify.store import VerifyStore, identifier

PROJECT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo():
    directory = PROJECT / ".test-tmp"
    directory.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ac-", dir=directory) as name:
        yield Path(name)


def write(repo, name, text):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def prepare(repo, source="from app import VALUE\n\ndef test_value():\n    assert VALUE == 1\n",
            *, risk="R2", allowed=None, protected=None):
    write(repo, "app.py", "VALUE = 1\n")
    write(repo, "tests/test_oracle.py", source)
    store = VerifyStore(repo)
    store.create_snapshot()
    change = store.create_change("counterexample", risk, allowed, protected)
    store.freeze_oracle(change["change_id"], ["tests/test_oracle.py"])
    return store, change["change_id"]


def observed(store, change_id, **kwargs):
    return verify_change(store, change_id, python_exe=sys.executable, **kwargs)


def test_AC01_zero_collected_holds(repo):
    store, change_id = prepare(repo, "# no tests\n")
    with store:
        result = observed(store, change_id)
        assert result["run"]["raw_exit_code"] == 5
        assert result["run"]["execution_status"] == "COMPLETED"
        assert result["run"]["collected_count"] == 0
        assert result["decision"] == "HOLD"
        assert "NO_REQUIRED_CHECKS_EXECUTED" in result["reason_codes"]


def test_AC02_required_skip_holds(repo):
    store, change_id = prepare(repo, "import pytest\n\n@pytest.mark.skip(reason='unavailable')\n"
                                      "def test_value():\n    assert False\n")
    with store:
        result = observed(store, change_id)
        assert result["run"]["collected_count"] == 1
        assert result["run"]["skipped_count"] == 1
        assert result["decision"] == "HOLD"
        assert "REQUIRED_CHECK_SKIPPED" in result["reason_codes"]


def test_AC03_failed_requirement_beats_wrapper_success(repo):
    store, change_id = prepare(repo)
    with store:
        write(repo, "app.py", "VALUE = 2\n")
        result = observed(store, change_id, wrapper_reported_ok=True)
        assert result["run"]["failed_count"] == 1
        assert result["decision"] == "FAIL"
        assert "REQUIREMENT_VIOLATION" in result["reason_codes"]
        assert store.conn.execute("SELECT wrapper_reported_ok FROM runs").fetchone()[0] == 1
        with pytest.raises(PermissionError, match="must PASS"):
            approve_change(store, change_id, "reviewer")


@pytest.mark.parametrize("override", ["candidate_hash_override", "oracle_hash_override"])
def test_AC04_stale_evidence_holds(repo, override):
    store, change_id = prepare(repo)
    with store:
        result = observed(store, change_id, **{override: "0" * 64})
        assert result["run"]["passed_count"] == 1
        assert result["decision"] == "HOLD"
        assert "STALE_EVIDENCE" in result["reason_codes"]


@pytest.mark.parametrize("target,allowed,protected,reason", [
    ("outside.py", ["app.py"], [], "OUTSIDE_ALLOWED_PATHS"),
    ("app.py", ["*.py"], ["app.py"], "PROTECTED_PATH_VIOLATION"),
    ("tests/conftest.py", [], [], "PROTECTED_PATH_VIOLATION"),
])
def test_AC07_patch_scope_and_protection_fail(repo, target, allowed, protected, reason):
    store, change_id = prepare(repo, allowed=allowed, protected=protected)
    with store:
        write(repo, target, "VALUE = 1\n# unauthorized edit\n")
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert reason in result["reason_codes"]


def test_AC08_implementer_cannot_freeze_oracle(repo):
    store, change_id = prepare(repo)
    with store:
        with pytest.raises(PermissionError, match="^implementer cannot freeze oracle$"):
            store.freeze_oracle(change_id, ["tests/test_oracle.py"], author_role="implementer")
        assert store.latest_oracle(change_id)["revision"] == 1


def test_AC08_frozen_oracle_is_protected(repo):
    store, change_id = prepare(repo)
    with store:
        write(repo, "tests/test_oracle.py", "def test_value():\n    assert True\n")
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert "PROTECTED_PATH_VIOLATION" in result["reason_codes"]


@pytest.mark.parametrize("new", [
    "import pytest\n@pytest.mark.skip\ndef test_aux():\n    assert True\n",
    "import pytest\n@pytest.mark.skipif(True, reason='x')\ndef test_aux():\n    assert True\n",
    "import pytest\n@pytest.mark.xfail\ndef test_aux():\n    assert True\n",
    "import pytest\ndef test_aux():\n    pytest.skip('x')\n    assert True\n",
    "import unittest\n@unittest.skip('x')\ndef test_aux():\n    assert True\n",
    "from pytest import mark as m\n@m.skip\ndef test_aux():\n    assert True\n",
    "def test_aux():\n    pass\n",
    "def test_aux():\n    assert 1 == 1\n",
])
def test_AC08_new_skip_or_removed_assert_is_detected_without_git(repo, new):
    write(repo, "app.py", "VALUE = 1\n")
    write(repo, "tests/test_oracle.py", "def test_oracle():\n    assert True\n")
    write(repo, "tests/test_aux.py", "def test_aux():\n    assert True\n")
    with VerifyStore(repo) as store:
        store.create_snapshot()
        change = store.create_change("test weakening", "R2")
        change_id = change["change_id"]
        store.freeze_oracle(change_id, ["tests/test_oracle.py"])
        assert run_pytest_oracle(repo, ["tests/test_aux.py"]).passed_count == 1
        write(repo, "tests/test_aux.py", new)
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert "TEST_WEAKENING_DETECTED" in result["reason_codes"]


def test_AC08_removed_pytest_raises_is_detected(repo):
    store, change_id = prepare(repo)
    with store:
        write(repo, "tests/test_aux.py", "import pytest\ndef test_aux():\n"
                                        "    with pytest.raises(ValueError):\n        int('x')\n")
        snapshot = store.create_snapshot()
        assert run_pytest_oracle(repo, ["tests/test_aux.py"]).passed_count == 1
        write(repo, "tests/test_aux.py", "def test_aux():\n    pass\n")
        guard = check_patch_guard(repo, json.loads(snapshot["manifest_json"]), [], [], [])
        assert "TEST_WEAKENING_DETECTED" in guard.violations


@pytest.mark.parametrize("changed", ["candidate", "oracle", "evidence"])
def test_AC12_approval_binds_tree_oracle_and_evidence(repo, changed):
    store, change_id = prepare(repo)
    with store:
        result = observed(store, change_id)
        assert result["decision"] == "PASS"
        approval = approve_change(store, change_id, "reviewer")
        assert verify_approval(store, change_id, approval["approval_id"]).valid
        if changed == "candidate":
            path = repo / "app.py"
            path.write_bytes(path.read_bytes() + b" ")
        elif changed == "oracle":
            path = repo / "tests/test_oracle.py"
            path.write_bytes(path.read_bytes() + b" ")
        else:
            # Append a corrupt approval rather than bypassing append-only triggers.
            approval = dict(approval, approval_id=identifier(),
                            evidence_hash=("0" if approval["evidence_hash"][0] != "0" else "1") +
                                          approval["evidence_hash"][1:])
            with store.conn:
                store._insert("approvals", approval)
        assert not verify_approval(store, change_id, approval["approval_id"]).valid


@pytest.mark.parametrize("source,executable", [
    ("def test_broken(:\n    pass\n", None),
    ("import pytest\npytest.exit('interrupted', returncode=2)\n", None),
    ("import pytest\npytest.exit('internal', returncode=3)\n", None),
    ("import pytest\npytest.exit('usage', returncode=4)\n", None),
    ("def test_ok():\n    assert True\n", "/does/not/exist/python"),
])
def test_AC18_execution_errors_hold(repo, source, executable):
    store, change_id = prepare(repo, source)
    with store:
        result = verify_change(store, change_id, python_exe=executable or sys.executable)
        assert result["run"]["execution_status"] == "ERROR"
        assert result["decision"] == "HOLD"
        assert "EXECUTION_INCOMPLETE" in result["reason_codes"]


def test_AC18_real_timeout_holds(repo):
    store, change_id = prepare(repo, "import time\ndef test_slow():\n    time.sleep(5)\n")
    with store:
        run = run_pytest_oracle(repo, ["tests/test_oracle.py"], timeout=1)
        assert run.execution_status == "ERROR"
        assert "timeout" in run.stderr
        tree = compute_tree_hash(repo)[0]
        oracle = store.latest_oracle(change_id)["oracle_hash"]
        evaluation = evaluate_gate(risk=assess_risk("R2", []), guard=GuardResult(True, [], []),
            run=run, candidate_tree_hash=tree, current_tree_hash=tree,
            oracle_hash=oracle, current_oracle_hash=oracle)
        assert evaluation.decision == "HOLD"
        assert "EXECUTION_INCOMPLETE" in evaluation.reason_codes


def test_AC19_r0_cannot_hide_one_line_auth_change(repo):
    store, change_id = prepare(repo, risk="R0")
    with store:
        write(repo, "auth.py", "ENABLED = False\n")
        result = observed(store, change_id)
        assert result["risk"]["effective_risk"] == "R4"
        assert result["risk"]["downgrade_blocked"] is True
        assert result["decision"] == "HOLD"


@pytest.mark.parametrize("name", ["prompt.txt", "prompts/readme.md", "config.md", "config",
                                  "settings.yaml", "data.json", "build.toml", ".env", "run.py"])
def test_AC20_prompts_configuration_and_code_never_r0(repo, name):
    store, change_id = prepare(repo, risk="R0")
    with store:
        write(repo, name, "# change\n")
        result = observed(store, change_id)
        assert result["risk"]["effective_risk"] == "R2"
        assert result["decision"] == "HOLD"
        assert "PLAN_ESCALATED" in result["reason_codes"]


def test_AC21_diff_escalation_is_persisted(repo):
    store, change_id = prepare(repo)
    with store:
        write(repo, "schema.py", "VERSION = 2\n")
        result = observed(store, change_id)
        assert result["risk"]["escalated"] is True
        assert result["decision"] == "HOLD"
        assert "PLAN_ESCALATED" in result["reason_codes"]
        change = store.get_change(change_id)
        assert change["initial_risk_class"] == "R2"
        assert change["current_risk_class"] == "R3"


def test_AC22_pure_document_r0_static_pass_with_zero_tests(repo):
    store, change_id = prepare(repo, "# empty oracle\n", risk="R0")
    with store:
        write(repo, "README.md", "Documentation only.\n")
        result = observed(store, change_id)
        assert result["run"]["collected_count"] == 0
        assert result["decision"] == "PASS"
        assert not result["reason_codes"]


@pytest.mark.parametrize("name,expected", [("POLICY.md", "R4"), ("DTO/readme.md", "R3"),
    ("contracts.py", "R3"), ("images/logo.svg", "R0"), ("notes.rst", "R0"),
    ("photo.png", "R0"), ("unknown.bin", "R2")])
def test_risk_patterns_are_case_insensitive_and_conservative(name, expected):
    assert classify_paths([name])[0] == expected


def test_AC28_adrs_only_supersede_by_appending(repo):
    with VerifyStore(repo) as store:
        old = store.add_adr("database?", "sqlite", "local MVP", alternatives=["postgres"])
        new = store.add_adr("database?", "postgres", "larger scale", supersedes_id=old["adr_id"])
        assert new["supersedes_id"] == old["adr_id"]
        assert store.list_adrs() == [old, new]
        with pytest.raises(ValueError, match="not found"):
            store.add_adr("q", "c", "r", supersedes_id="missing")
        with pytest.raises(AttributeError):
            store.update_adr(old["adr_id"], choice="overwritten")
        for sql in ("UPDATE decisions SET choice='changed'", "DELETE FROM decisions"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only ledger violation"):
                with store.conn:
                    store.conn.execute(sql)
        assert store.list_adrs() == [old, new]


@pytest.mark.parametrize("kind", ["file", "directory", "excluded", "dangling"])
def test_P04_links_rejected_before_resolution_even_inside_root(repo, kind):
    write(repo, "data.txt", "safe\n")
    (repo / "dir").mkdir()
    name = ".venv" if kind == "excluded" else "link"
    target = repo / ("dir" if kind in ("directory", "excluded") else
                     "missing" if kind == "dangling" else "data.txt")
    (repo / name).symlink_to(target, target_is_directory=kind in ("directory", "excluded"))
    with pytest.raises(SymlinkEscapeError, match="symlink forbidden"):
        compute_tree_hash(repo)
    result = check_patch_guard(repo, [], [], [], [])
    assert result.passed is False
    assert result.violations == ["SYMLINK_ESCAPE"]


def test_P04_allowed_link_must_stay_inside_root_and_cycles_rejected(repo):
    write(repo, "data.txt", "safe\n")
    link = repo / "link.txt"
    link.symlink_to(repo / "data.txt")
    _, manifest = compute_tree_hash(repo, allow_symlinks=True)
    assert len(manifest) == 2
    link.unlink()
    link.symlink_to(repo.parent)
    with pytest.raises(SymlinkEscapeError, match="escapes root"):
        compute_tree_hash(repo, allow_symlinks=True)
    link.unlink()
    link.symlink_to(repo, target_is_directory=True)
    with pytest.raises(SymlinkEscapeError, match="cyclic"):
        compute_tree_hash(repo, allow_symlinks=True)


def test_P04_verify_persists_fail_without_running_unsafe_tree(repo):
    store, change_id = prepare(repo)
    with store:
        (repo / "link").symlink_to(repo.parent)
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert "SYMLINK_ESCAPE" in result["reason_codes"]
        assert result["run"]["collected_count"] == 0


def test_P06_failure_cannot_be_hidden_by_green_rerun_of_same_identity(repo, monkeypatch):
    source = "import os\ndef test_environment():\n    assert os.environ.get('DEV_VERIFY_AC_PASS') == 'yes'\n"
    store, change_id = prepare(repo, source)
    with store:
        monkeypatch.setenv("DEV_VERIFY_AC_PASS", "no")
        first = observed(store, change_id)
        assert first["decision"] == "FAIL"
        monkeypatch.setenv("DEV_VERIFY_AC_PASS", "yes")
        second = observed(store, change_id)
        assert second["candidate_tree_hash"] == first["candidate_tree_hash"]
        assert second["oracle_hash"] == first["oracle_hash"]
        assert second["run"]["passed_count"] == 1
        assert second["decision"] == "FAIL"
        assert "PRIOR_FAILURE_UNRESOLVED" in second["reason_codes"]
        with pytest.raises(PermissionError):
            approve_change(store, change_id, "reviewer")


def test_P06_prior_hold_cannot_be_hidden_by_same_identity(repo):
    store, change_id = prepare(repo)
    with store:
        first = verify_change(store, change_id, python_exe="/missing/python")
        assert first["decision"] == "HOLD"
        second = observed(store, change_id)
        assert second["run"]["passed_count"] == 1
        assert second["decision"] == "HOLD"
        assert "PRIOR_HOLD_UNRESOLVED" in second["reason_codes"]
        # A distinct phase is a distinct observation identity.
        assert observed(store, change_id, gate_phase="PREFLIGHT")["decision"] == "PASS"
        # New candidate bytes resolve the identity-specific block.
        write(repo, "app.py", "VALUE = 1\n# reviewed candidate revision\n")
        assert observed(store, change_id)["decision"] == "PASS"


def test_P06_a_recorded_fail_decision_blocks_even_without_failed_test_count(repo):
    store, change_id = prepare(repo)
    with store:
        actual = run_pytest_oracle(repo, ["tests/test_oracle.py"])
        assert actual.passed_count == 1
        run = store.add_run(change_id=change_id, gate_phase="RUNTIME",
            candidate_tree_hash=compute_tree_hash(repo)[0],
            oracle_hash=store.latest_oracle(change_id)["oracle_hash"], result=actual)
        store.add_gate_decision(run, GateEvaluation("FAIL", ["PROTECTED_PATH_VIOLATION"],
                                                   ["PROTECTED_PATH_VIOLATION"], []))
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert "PRIOR_FAILURE_UNRESOLVED" in result["reason_codes"]


def test_P09_all_four_ledgers_reject_update_and_delete_and_keep_fk_wal(repo):
    store, change_id = prepare(repo)
    with store:
        assert observed(store, change_id)["decision"] == "PASS"
        approve_change(store, change_id, "reviewer")
        store.add_adr("q", "c", "r", change_id=change_id)
        assert store.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert store.conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert len(store.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()) >= 7
        for table in ("runs", "gate_decisions", "approvals", "decisions"):
            original = [tuple(row) for row in store.conn.execute(f"SELECT * FROM {table}")]
            assert original
            for sql in (f"UPDATE {table} SET change_id=change_id", f"DELETE FROM {table}"):
                with pytest.raises(sqlite3.IntegrityError, match="append-only ledger violation"):
                    with store.conn:
                        store.conn.execute(sql)
            assert [tuple(row) for row in store.conn.execute(f"SELECT * FROM {table}")] == original
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            store.conn.execute("INSERT INTO decisions VALUES ('bad','missing','q','c','r','[]','x',NULL,'now')")
        store.conn.rollback()


def test_hashes_are_canonical_recursive_sorted_and_byte_sensitive(repo):
    decomposed = {"e\u0301": ["가", {"s": "e\u0301"}]}
    composed = {"é": ["가", {"s": "é"}]}
    assert canonical_json(decomposed) == canonical_json(composed)
    assert sha256_canonical(decomposed) == sha256_canonical(composed)
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert sha256_text("a") == sha256_bytes(b"a")
    write(repo, "z.txt", "z")
    write(repo, "a.txt", "a")
    write(repo, ".git/ignored", "ignored")
    write(repo, "node_modules/ignored", "ignored")
    tree, manifest = compute_tree_hash(repo)
    assert [item["path"] for item in manifest] == ["a.txt", "z.txt"]
    assert tree == sha256_canonical(manifest)
    write(repo, "a.txt", "a ")
    assert compute_tree_hash(repo)[0] != tree


def test_nested_junit_cases_counted_once_and_all_outcomes_are_real(repo):
    source = ("import pytest\ndef test_pass():\n    assert True\n"
              "def test_fail():\n    assert False\n"
              "@pytest.mark.skip(reason='x')\ndef test_skip():\n    assert True\n")
    write(repo, "test_mixed.py", source)
    run = run_pytest_oracle(repo, ["test_mixed.py"])
    assert (run.collected_count, run.passed_count, run.failed_count, run.skipped_count) == (3, 1, 1, 1)
    assert run.execution_status == "COMPLETED"
    nested = '<testsuites><testsuite><testsuite><testcase name="x"/></testsuite></testsuite></testsuites>'
    assert parse_junit(nested) == (1, 1, 0, 0)


def test_git_index_untracked_deletion_and_dirty_snapshot_are_compared_to_snapshot(repo):
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    write(repo, "app.py", "VALUE = 1\n")
    write(repo, "gone.txt", "base\n")
    subprocess.run(["git", "-C", str(repo), "add", "app.py", "gone.txt"], check=True)
    with VerifyStore(repo) as store:
        snapshot = store.create_snapshot()
        manifest = json.loads(snapshot["manifest_json"])
        assert check_patch_guard(repo, manifest, [], [], []).changed_paths == []
        write(repo, "app.py", "VALUE = 2\n")
        write(repo, "new.txt", "untracked\n")
        (repo / "gone.txt").unlink()
        result = check_patch_guard(repo, manifest, [], [], [])
        assert set(result.changed_paths) == {"app.py", "gone.txt", "new.txt"}


def test_snapshot_blob_corruption_is_rejected(repo):
    store, change_id = prepare(repo)
    with store:
        snapshot = store.get_snapshot(store.get_change(change_id)["snapshot_id"])
        item = next(item for item in json.loads(snapshot["manifest_json"]) if item["path"].endswith("test_oracle.py"))
        (repo / ".dev-verify" / "blobs" / item["sha256"]).write_bytes(b"tampered")
        write(repo, "tests/test_oracle.py", "def test_x():\n    pass\n")
        with pytest.raises(ValueError, match="integrity mismatch"):
            observed(store, change_id)


def test_approval_requires_runtime_and_latest_observation(repo):
    store, change_id = prepare(repo)
    with store:
        assert observed(store, change_id, gate_phase="PREFLIGHT")["decision"] == "PASS"
        with pytest.raises(PermissionError, match="runtime"):
            approve_change(store, change_id, "reviewer")
        assert observed(store, change_id)["decision"] == "PASS"
        approval = approve_change(store, change_id, "reviewer")
        assert verify_approval(store, change_id, approval["approval_id"]).valid
        # A later failed execution invalidates the prior approval even for identical bytes.
        assert verify_change(store, change_id, python_exe="/missing/python")["decision"] == "HOLD"
        assert not verify_approval(store, change_id, approval["approval_id"]).valid
        with pytest.raises(PermissionError):
            approve_change(store, change_id, "reviewer")


def test_execution_that_changes_candidate_cannot_approve_old_tree(repo):
    source = ("from pathlib import Path\ndef test_mutation():\n"
              "    Path('app.py').write_text('VALUE = 2\\n')\n    assert True\n")
    store, change_id = prepare(repo, source)
    with store:
        result = observed(store, change_id)
        assert result["run"]["passed_count"] == 1
        assert result["decision"] == "HOLD"
        assert "STALE_EVIDENCE" in result["reason_codes"]
        with pytest.raises(PermissionError):
            approve_change(store, change_id, "reviewer")


@pytest.mark.parametrize("report_action", ["unlink()", "write_text('not XML')"])
@pytest.mark.parametrize("assertion", ["True", "False"])
def test_missing_or_malformed_real_junit_is_incomplete(repo, report_action, assertion):
    write(repo, "conftest.py", "from pathlib import Path\ndef pytest_unconfigure(config):\n"
                              f"    Path(config.option.xmlpath).{report_action}\n")
    write(repo, "test_report.py", f"def test_check():\n    assert {assertion}\n")
    result = run_pytest_oracle(repo, ["test_report.py"])
    assert result.raw_exit_code == (0 if assertion == "True" else 1)
    assert result.execution_status == "ERROR"
    assert result.collected_count == 0


def test_signal_termination_is_execution_error(repo):
    write(repo, "test_signal.py", "import os, signal\ndef test_terminated():\n"
                                  "    os.kill(os.getpid(), signal.SIGTERM)\n")
    result = run_pytest_oracle(repo, ["test_signal.py"])
    assert result.raw_exit_code < 0
    assert result.execution_status == "ERROR"


def test_P06_failure_observation_without_decision_still_blocks(repo, monkeypatch):
    source = "import os\ndef test_check():\n    assert os.environ['DEV_VERIFY_AC_PASS'] == 'yes'\n"
    store, change_id = prepare(repo, source)
    with store:
        monkeypatch.setenv("DEV_VERIFY_AC_PASS", "no")
        failed = run_pytest_oracle(repo, ["tests/test_oracle.py"])
        assert failed.failed_count == 1
        store.add_run(change_id=change_id, gate_phase="RUNTIME", result=failed,
            candidate_tree_hash=compute_tree_hash(repo)[0],
            oracle_hash=store.latest_oracle(change_id)["oracle_hash"])
        monkeypatch.setenv("DEV_VERIFY_AC_PASS", "yes")
        result = observed(store, change_id)
        assert result["run"]["passed_count"] == 1
        assert result["decision"] == "FAIL"
        assert "PRIOR_FAILURE_UNRESOLVED" in result["reason_codes"]


def test_unicode_oracle_paths_are_bound_and_protected_in_both_normal_forms(repo):
    write(repo, "app.py", "VALUE = 1\n")
    name = "tests/test_cafe\u0301.py"
    path = write(repo, name, "def test_cafe():\n    assert True\n")
    with VerifyStore(repo) as store:
        store.create_snapshot()
        change_id = store.create_change("Unicode oracle", "R2")["change_id"]
        oracle = store.freeze_oracle(change_id, [name])
        assert observed(store, change_id)["decision"] == "PASS"
        path.write_bytes(path.read_bytes() + b" ")
        from dev_verify.store import oracle_fingerprint
        assert oracle_fingerprint(repo, [name]) != oracle["oracle_hash"]
        result = observed(store, change_id)
        assert result["decision"] == "FAIL"
        assert "PROTECTED_PATH_VIOLATION" in result["reason_codes"]


def test_oracle_paths_cannot_use_excluded_metadata_or_escape_repo(repo):
    store, change_id = prepare(repo)
    with store:
        for path in ("../test_outside.py", "/tmp/test_outside.py", ".dev-verify/test.py",
                     ".venv/test.py", "--override-ini=x"):
            with pytest.raises(ValueError):
                store.freeze_oracle(change_id, [path])
        assert store.latest_oracle(change_id)["revision"] == 1
