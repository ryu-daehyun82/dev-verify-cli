"""Run real pytest and derive check counts from its JUnit report."""

import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class PytestRunResult:
    execution_status: str
    collected_count: int = 0
    passed_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
    raw_exit_code: int = -1
    stdout: str = ""
    stderr: str = ""
    junit_xml: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def parse_junit(xml: str) -> tuple[int, int, int, int]:
    root = ET.fromstring(xml)
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError("not a JUnit report")
    cases = list(root.iter("testcase"))
    # pytest collection errors are synthetic testcases; they are execution errors,
    # not observations of a failed requirement.
    real = [case for case in cases if not any(
        error.get("message", "").startswith("collection failure") for error in case.findall("error"))]
    failed = sum(case.find("failure") is not None or case.find("error") is not None for case in real)
    skipped = sum(case.find("skipped") is not None and case.find("failure") is None and
                  case.find("error") is None for case in real)
    return len(real), len(real) - failed - skipped, failed, skipped


def run_pytest_oracle(repo_root: Path, test_paths: list[str], *, python_exe: str | None = None,
                      timeout: int = 120) -> PytestRunResult:
    with tempfile.TemporaryDirectory(prefix="dev-verify-junit-") as directory:
        report = Path(directory) / "report.xml"
        command = [python_exe or sys.executable, "-m", "pytest", "-v", f"--junitxml={report}",
                   "--", *test_paths]
        env = os.environ.copy()
        # External pytest options/plugins must not silently replace required checks.
        env.pop("PYTEST_ADDOPTS", None)
        env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            proc = subprocess.run(command, cwd=repo_root, capture_output=True, text=True,
                                  errors="replace", timeout=timeout, env=env)
        except subprocess.TimeoutExpired as exc:
            def decode(value):
                return value.decode("utf-8", "replace") if isinstance(value, bytes) else value or ""
            return PytestRunResult("ERROR", raw_exit_code=-1, stdout=decode(exc.stdout),
                                   stderr="timeout: " + decode(exc.stderr))
        except OSError as exc:
            return PytestRunResult("ERROR", raw_exit_code=-1, stderr=str(exc))
        xml = report.read_text(encoding="utf-8") if report.exists() else ""
        try:
            counts = parse_junit(xml)
            parsed = True
        except (ET.ParseError, ValueError):
            counts = (0, 0, 0, 0)
            parsed = False
        status = "COMPLETED" if proc.returncode in (0, 1, 5) and parsed else "ERROR"
        if proc.returncode == 5:
            counts = (0, 0, 0, 0)
            status = "COMPLETED"
        # A nonstandard exit code always wins over a zero/successful report.
        if proc.returncode not in (0, 1, 5):
            status = "ERROR"
        return PytestRunResult(status, *counts, proc.returncode, proc.stdout, proc.stderr, xml)
