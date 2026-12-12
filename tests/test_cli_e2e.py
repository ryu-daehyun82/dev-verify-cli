"""Public CLI exercised in real temporary Git repositories (no commits)."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo():
    directory = PROJECT / ".test-tmp"
    directory.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="e2e-", dir=directory) as name:
        path = Path(name)
        subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
        (path / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (path / "tests").mkdir()
        (path / "tests/test_oracle.py").write_text(
            "from app import VALUE\n\ndef test_value():\n    assert VALUE == 1\n", encoding="utf-8")
        yield path


def cli(repo, *args, expected=0):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run([sys.executable, "-m", "dev_verify", "--json", *args,
                             "--repo", str(repo)], cwd=repo, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == expected, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert not result.stderr, result.stderr
    return payload


def setup_change(repo, risk="R2"):
    initialized = cli(repo, "init")
    assert Path(initialized["db_path"]).is_file()
    snapshot = cli(repo, "snapshot")
    assert snapshot["tree_hash"]
    change = cli(repo, "change", "create", "--title", "실제 CLI 검증", "--risk", risk,
                 "--allow", "app.py", "tests/*.py")
    return change["change_id"]


def test_cli_end_to_end_weakening_fail_restore_pass_approve_and_one_byte_rejection(repo):
    change_id = setup_change(repo)
    oracle = cli(repo, "oracle", "freeze", "--change-id", change_id,
                 "--test", "tests/test_oracle.py", "--frozen-by", "reviewer", "--role", "verifier")
    assert oracle["revision"] == 1
    path = repo / "tests/test_oracle.py"
    original = path.read_bytes()
    path.write_text("def test_value():\n    pass\n", encoding="utf-8")
    failed = cli(repo, "verify", "--change-id", change_id, "--wrapper-ok",
                 "--python", sys.executable, expected=1)
    assert failed["decision"] == "FAIL"
    assert {"PROTECTED_PATH_VIOLATION", "TEST_WEAKENING_DETECTED"} <= set(failed["reason_codes"])
    path.write_bytes(original)
    (repo / "app.py").write_text("VALUE = 1 + 0\n", encoding="utf-8")
    passed = cli(repo, "verify", "--change-id", change_id, "--phase", "RUNTIME",
                 "--python", sys.executable)
    assert passed["decision"] == "PASS"
    assert passed["run"]["passed_count"] == 1
    approval = cli(repo, "approve", "--change-id", change_id, "--approver", "reviewer",
                   "--scope", "MVP acceptance")
    check_args = ("verify-approval", "--change-id", change_id,
                  "--approval-id", approval["approval_id"])
    assert cli(repo, *check_args)["valid"] is True
    app = repo / "app.py"
    app.write_bytes(app.read_bytes() + b" ")
    assert cli(repo, *check_args, expected=1)["valid"] is False
    rejection = cli(repo, "approve", "--change-id", change_id, "--approver", "reviewer", expected=2)
    assert rejection["status"] == "REJECTED"
    with sqlite3.connect(repo / ".dev-verify/verify.db") as conn:
        assert conn.execute("SELECT decision FROM gate_decisions ORDER BY rowid").fetchall() == [("FAIL",), ("PASS",)]
        assert conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 1
    # The test used an unborn Git repo, so no commit was made even in the fixture.
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"], capture_output=True)
    assert head.returncode != 0


def test_cli_role_rejection_adr_supersession_and_json_command_depth(repo):
    change_id = setup_change(repo)
    denied = cli(repo, "oracle", "freeze", "--change-id", change_id,
                 "--test", "tests/test_oracle.py", "--role", "implementer", expected=2)
    assert denied["error"] == "implementer cannot freeze oracle"
    first = cli(repo, "adr", "add", "--change-id", change_id,
                "--question", "원장 저장소?", "--choice", "SQLite", "--rationale", "로컬 MVP")
    second = cli(repo, "adr", "--json", "add", "--change-id", change_id,
                 "--question", "원장 저장소?", "--choice", "SQLite WAL", "--rationale", "관측 직렬화",
                 "--supersedes", first["adr_id"])
    assert second["supersedes_id"] == first["adr_id"]
    listing = cli(repo, "adr", "list", "--change-id", change_id)
    assert [item["adr_id"] for item in listing["adrs"]] == [first["adr_id"], second["adr_id"]]
    assert cli(repo, "adr", "list")["adrs"] == listing["adrs"]
    denied = cli(repo, "adr", "add", "--question", "q", "--choice", "c", "--rationale", "r",
                 "--supersedes", "absent", expected=2)
    assert denied["status"] == "REJECTED"


@pytest.mark.parametrize("option", ["--candidate-hash-override", "--oracle-hash-override"])
def test_cli_stale_override_is_hold_and_persisted(repo, option):
    change_id = setup_change(repo)
    cli(repo, "oracle", "freeze", "--change-id", change_id, "--test", "tests/test_oracle.py",
        "--origin", "POST_DIFF")
    result = cli(repo, "verify", "--change-id", change_id, option, "0" * 64,
                 "--python", sys.executable, expected=1)
    assert result["decision"] == "HOLD"
    assert "STALE_EVIDENCE" in result["reason_codes"]
