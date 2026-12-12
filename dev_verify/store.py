"""SQLite persistence and immutable observations/decisions."""

import json
import sqlite3
import subprocess
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .hashing import (EXCLUDED_DIRS, SymlinkEscapeError, canonical_json, compute_tree_hash,
                      sha256_bytes, sha256_canonical)
from .risk import RISK_ORDER

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
 snapshot_id TEXT PRIMARY KEY, repo_root TEXT NOT NULL, git_head TEXT NOT NULL,
 tree_hash TEXT NOT NULL, dirty_overlay_hash TEXT NOT NULL,
 manifest_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes (
 change_id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
 title TEXT NOT NULL, initial_risk_class TEXT NOT NULL, current_risk_class TEXT NOT NULL,
 allowed_paths_json TEXT NOT NULL, protected_paths_json TEXT NOT NULL,
 status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oracles (
 oracle_id TEXT PRIMARY KEY, change_id TEXT NOT NULL REFERENCES changes(change_id),
 revision INTEGER NOT NULL, origin TEXT NOT NULL CHECK(origin IN ('PRE_IMPL','POST_DIFF')),
 test_paths_json TEXT NOT NULL, oracle_hash TEXT NOT NULL, frozen_by TEXT NOT NULL,
 author_role TEXT NOT NULL, frozen_at TEXT NOT NULL, UNIQUE(change_id, revision));
CREATE TABLE IF NOT EXISTS runs (
 run_id TEXT PRIMARY KEY, change_id TEXT NOT NULL REFERENCES changes(change_id),
 gate_phase TEXT NOT NULL CHECK(gate_phase IN ('PREFLIGHT','RUNTIME')),
 candidate_tree_hash TEXT NOT NULL, oracle_hash TEXT NOT NULL,
 execution_status TEXT NOT NULL, collected_count INTEGER NOT NULL,
 passed_count INTEGER NOT NULL, failed_count INTEGER NOT NULL, skipped_count INTEGER NOT NULL,
 raw_exit_code INTEGER NOT NULL, wrapper_reported_ok INTEGER NOT NULL,
 evidence_hash TEXT NOT NULL, details_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gate_decisions (
 decision_id TEXT PRIMARY KEY, change_id TEXT NOT NULL REFERENCES changes(change_id),
 run_id TEXT NOT NULL REFERENCES runs(run_id), gate_phase TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('PASS','FAIL','HOLD')),
 reason_codes_json TEXT NOT NULL, violated_json TEXT NOT NULL, missing_json TEXT NOT NULL,
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
 approval_id TEXT PRIMARY KEY, change_id TEXT NOT NULL REFERENCES changes(change_id),
 decision_id TEXT NOT NULL REFERENCES gate_decisions(decision_id),
 candidate_tree_hash TEXT NOT NULL, oracle_hash TEXT NOT NULL, evidence_hash TEXT NOT NULL,
 approver TEXT NOT NULL, scope TEXT NOT NULL, approved_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (
 adr_id TEXT PRIMARY KEY, change_id TEXT REFERENCES changes(change_id),
 question TEXT NOT NULL, choice TEXT NOT NULL, rationale TEXT NOT NULL,
 alternatives_json TEXT NOT NULL, status TEXT NOT NULL,
 supersedes_id TEXT REFERENCES decisions(adr_id), created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS runs_identity ON runs
 (change_id, gate_phase, candidate_tree_hash, oracle_hash);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def identifier() -> str:
    return str(uuid.uuid4())


def git_output(repo_root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo_root), *args],
                            capture_output=True, text=True, errors="replace")
    return result.stdout.strip() if result.returncode == 0 else ""


def normalize_test_paths(test_paths: list[str]) -> list[str]:
    result = []
    for name in test_paths:
        path = Path(name)
        if not name or path.is_absolute() or ".." in path.parts or name.startswith("-"):
            raise ValueError(f"oracle path must be relative within repo: {name}")
        normalized = path.as_posix()
        if normalized == "." or any(part.startswith("-") for part in path.parts):
            raise ValueError(f"oracle must name a test file or directory: {name}")
        if any(part in EXCLUDED_DIRS for part in path.parts):
            raise ValueError(f"oracle path is excluded from tree hashing: {name}")
        result.append(normalized)
    if not result:
        raise ValueError("at least one oracle test path is required")
    return sorted(set(result))


def oracle_fingerprint(repo_root: Path, test_paths: list[str]) -> str:
    paths = normalize_test_paths(test_paths)
    _, manifest = compute_tree_hash(repo_root)
    def contains(file_path, name):
        file_path = unicodedata.normalize("NFC", file_path)
        name = unicodedata.normalize("NFC", name)
        return file_path == name or file_path.startswith(name + "/")
    files = [item for item in manifest if any(
        contains(item["path"], name) for name in paths)]
    # Missing paths still have a deterministic fingerprint, distinct from the frozen one.
    missing = [name for name in paths if not any(
        contains(item["path"], name) for item in files)]
    return sha256_canonical({"test_paths": paths, "files": files, "missing": missing})


class VerifyStore:
    def __init__(self, repo_root: Path):
        root = Path(repo_root).absolute()
        if root.is_symlink():
            raise SymlinkEscapeError("symlink forbidden: .")
        if not root.is_dir():
            raise ValueError(f"repository is not a directory: {root}")
        self.repo_root = root.resolve()
        self.state_dir = self.repo_root / ".dev-verify"
        # Do not follow a redirected database/blob location.
        for path in (self.state_dir, self.state_dir / "verify.db", self.state_dir / "blobs",
                     self.state_dir / "verify.db-wal", self.state_dir / "verify.db-shm"):
            if path.is_symlink():
                raise SymlinkEscapeError(f"symlink forbidden: {path.name}")
        self.state_dir.mkdir(exist_ok=True)
        self.db_path = self.state_dir / "verify.db"
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        for table in ("runs", "gate_decisions", "approvals", "decisions"):
            for operation in ("UPDATE", "DELETE"):
                self.conn.execute(f"""CREATE TRIGGER IF NOT EXISTS {table}_no_{operation.lower()}
                    BEFORE {operation} ON {table} BEGIN
                    SELECT RAISE(ABORT, 'append-only ledger violation'); END""")
        self.conn.commit()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.conn.close()

    def _insert(self, table: str, values: dict) -> dict:
        columns = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", tuple(values.values()))
        return values

    def _get(self, table: str, key: str, value: str) -> dict:
        row = self.conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (value,)).fetchone()
        if row is None:
            raise ValueError(f"{table} record not found: {value}")
        return dict(row)

    def get_change(self, change_id: str) -> dict:
        return self._get("changes", "change_id", change_id)

    def get_snapshot(self, snapshot_id: str) -> dict:
        return self._get("snapshots", "snapshot_id", snapshot_id)

    def latest_oracle(self, change_id: str) -> dict:
        self.get_change(change_id)
        row = self.conn.execute("SELECT * FROM oracles WHERE change_id=? ORDER BY revision DESC LIMIT 1",
                                (change_id,)).fetchone()
        if row is None:
            raise ValueError("no frozen oracle for change")
        return dict(row)

    def create_snapshot(self) -> dict:
        tree_hash, manifest = compute_tree_hash(self.repo_root)
        blob_dir = self.state_dir / "blobs"
        blob_dir.mkdir(exist_ok=True)
        for item in manifest:
            data = (self.repo_root / item["path"]).read_bytes()
            if sha256_bytes(data) != item["sha256"]:
                raise ValueError("repository changed while snapshotting")
            blob = blob_dir / item["sha256"]
            if blob.is_symlink():
                raise SymlinkEscapeError("symlink forbidden: snapshot blob")
            if blob.exists():
                if sha256_bytes(blob.read_bytes()) != item["sha256"]:
                    raise ValueError("snapshot blob integrity mismatch")
            else:
                blob.write_bytes(data)
        if compute_tree_hash(self.repo_root)[0] != tree_hash:
            raise ValueError("repository changed while snapshotting")
        head = git_output(self.repo_root, "rev-parse", "HEAD") or "UNBORN_OR_NON_GIT"
        overlay = git_output(self.repo_root, "status", "--porcelain=v1", "--untracked-files=all")
        record = dict(snapshot_id=identifier(), repo_root=str(self.repo_root), git_head=head,
                      tree_hash=tree_hash, dirty_overlay_hash=sha256_canonical(
                          {"status": overlay, "tree_hash": tree_hash}),
                      # Preserve lexical filesystem spellings (e.g. NFD filenames).
                      manifest_json=json.dumps(manifest, ensure_ascii=False, sort_keys=True), created_at=now())
        with self.conn:
            self._insert("snapshots", record)
        return record

    def create_change(self, title: str, risk: str, allowed_paths: list[str] | None = None,
                      protected_paths: list[str] | None = None) -> dict:
        if risk not in RISK_ORDER:
            raise ValueError(f"unknown risk: {risk}")
        snapshot = self.conn.execute("SELECT snapshot_id FROM snapshots ORDER BY rowid DESC LIMIT 1").fetchone()
        if snapshot is None:
            raise ValueError("create a snapshot before creating a change")
        timestamp = now()
        record = dict(change_id=identifier(), snapshot_id=snapshot[0], title=title,
                      initial_risk_class=risk, current_risk_class=risk,
                      allowed_paths_json=canonical_json(allowed_paths or []),
                      protected_paths_json=canonical_json(protected_paths or []),
                      status="OPEN", created_at=timestamp, updated_at=timestamp)
        with self.conn:
            self._insert("changes", record)
        return record

    def freeze_oracle(self, change_id: str, test_paths: list[str], *, frozen_by: str = "verifier",
                      author_role: str = "verifier", origin: str = "PRE_IMPL") -> dict:
        if author_role == "implementer":
            raise PermissionError("implementer cannot freeze oracle")
        if author_role != "verifier":
            raise ValueError("oracle author role must be verifier")
        if origin not in ("PRE_IMPL", "POST_DIFF"):
            raise ValueError("invalid oracle origin")
        self.get_change(change_id)
        paths = normalize_test_paths(test_paths)
        fingerprint = oracle_fingerprint(self.repo_root, paths)
        if any(not (self.repo_root / path).exists() for path in paths):
            raise ValueError("oracle path does not exist")
        with self.conn:
            revision = self.conn.execute("SELECT COALESCE(MAX(revision),0)+1 FROM oracles WHERE change_id=?",
                                         (change_id,)).fetchone()[0]
            record = dict(oracle_id=identifier(), change_id=change_id, revision=revision,
                          origin=origin, test_paths_json=json.dumps(paths, ensure_ascii=False), oracle_hash=fingerprint,
                          frozen_by=frozen_by, author_role=author_role, frozen_at=now())
            self._insert("oracles", record)
        return record

    def observations(self, change_id: str, gate_phase: str, candidate_tree_hash: str,
                     oracle_hash: str) -> list[dict]:
        return [dict(row) for row in self.conn.execute("""
            SELECT r.*, EXISTS(SELECT 1 FROM gate_decisions d
                WHERE d.run_id=r.run_id AND d.decision='FAIL') AS prior_fail,
                EXISTS(SELECT 1 FROM gate_decisions d
                WHERE d.run_id=r.run_id AND d.decision='HOLD') AS prior_hold
            FROM runs r WHERE change_id=? AND gate_phase=?
                AND candidate_tree_hash=? AND oracle_hash=? ORDER BY r.rowid
            """, (change_id, gate_phase, candidate_tree_hash, oracle_hash))]

    def add_run(self, *, change_id: str, gate_phase: str, candidate_tree_hash: str,
                oracle_hash: str, result, wrapper_reported_ok: bool = False,
                details: dict | None = None, commit: bool = True) -> dict:
        payload = result.to_dict()
        if details:
            payload["verification"] = details
        record = dict(run_id=identifier(), change_id=change_id, gate_phase=gate_phase,
                      candidate_tree_hash=candidate_tree_hash, oracle_hash=oracle_hash,
                      execution_status=result.execution_status, collected_count=result.collected_count,
                      passed_count=result.passed_count, failed_count=result.failed_count,
                      skipped_count=result.skipped_count, raw_exit_code=result.raw_exit_code,
                      wrapper_reported_ok=int(wrapper_reported_ok),
                      evidence_hash=sha256_canonical(payload), details_json=canonical_json(payload),
                      created_at=now())
        self._insert("runs", record)
        if commit:
            self.conn.commit()
        return record

    def add_gate_decision(self, run: dict, evaluation, *, commit: bool = True) -> dict:
        record = dict(decision_id=identifier(), change_id=run["change_id"], run_id=run["run_id"],
                      gate_phase=run["gate_phase"], decision=evaluation.decision,
                      reason_codes_json=canonical_json(evaluation.reason_codes),
                      violated_json=canonical_json(evaluation.violated),
                      missing_json=canonical_json(evaluation.missing), created_at=now())
        self._insert("gate_decisions", record)
        if commit:
            self.conn.commit()
        return record

    def add_adr(self, question: str, choice: str, rationale: str, *, change_id: str | None = None,
                alternatives: list | None = None, status: str = "ACCEPTED",
                supersedes_id: str | None = None) -> dict:
        if supersedes_id is not None:
            self._get("decisions", "adr_id", supersedes_id)
        if change_id is not None:
            self.get_change(change_id)
        record = dict(adr_id=identifier(), change_id=change_id, question=question, choice=choice,
                      rationale=rationale, alternatives_json=canonical_json(alternatives or []),
                      status=status, supersedes_id=supersedes_id, created_at=now())
        with self.conn:
            self._insert("decisions", record)
        return record

    def list_adrs(self, change_id: str | None = None) -> list[dict]:
        if change_id is None:
            rows = self.conn.execute("SELECT * FROM decisions ORDER BY rowid")
        else:
            rows = self.conn.execute("SELECT * FROM decisions WHERE change_id=? ORDER BY rowid", (change_id,))
        return [dict(row) for row in rows]
