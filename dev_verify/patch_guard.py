"""Guard patch scope, frozen tests, and newly weakened assertions."""

import ast
import difflib
import fnmatch
import subprocess
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .hashing import EXCLUDED_DIRS, SymlinkEscapeError, compute_tree_hash, sha256_bytes


@dataclass(frozen=True)
class GuardResult:
    passed: bool
    violations: list[str]
    changed_paths: list[str]
    current_tree_hash: str = ""
    details: dict | None = None


def matches(path: str, patterns: list[str]) -> bool:
    path = unicodedata.normalize("NFC", path)
    patterns = [unicodedata.normalize("NFC", pattern) for pattern in patterns]
    return any(fnmatch.fnmatchcase(path, pattern) or path == pattern.rstrip("/")
               or path.startswith(pattern.rstrip("/") + "/") for pattern in patterns)


def _git(repo_root: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True)
    return proc.stdout if proc.returncode == 0 else b""


def _git_paths(repo_root: Path) -> set[str]:
    result = set()
    entries = _git(repo_root, "status", "--porcelain=v1", "-z", "--untracked-files=all").split(b"\0")
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if not entry:
            continue
        result.add(entry[3:].decode("utf-8", "surrogateescape"))
        if b"R" in entry[:2] or b"C" in entry[:2]:
            if index < len(entries):
                result.add(entries[index].decode("utf-8", "surrogateescape"))
                index += 1
    result.update(p.decode("utf-8", "surrogateescape") for p in
                  _git(repo_root, "diff", "HEAD", "--name-only", "-z").split(b"\0") if p)
    return {p for p in result if p and not any(part in EXCLUDED_DIRS for part in Path(p).parts)}


def _syntax(source: str):
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError):
        return None


def _name(node, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return _name(node.value, aliases) + "." + node.attr
    return ""


def _metrics(source: str) -> tuple[int, int, list[str]]:
    tree = _syntax(source)
    if tree is None:
        return 0, 0, []
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = node.module + "." + alias.name
    assertions = sum(isinstance(node, ast.Assert) for node in ast.walk(tree))
    raises = 0
    skips = []
    for node in ast.walk(tree):
        target = node.func if isinstance(node, ast.Call) else node
        name = _name(target, aliases)
        if isinstance(node, ast.Call) and name == "pytest.raises":
            raises += 1
        if name in ("pytest.mark.skip", "pytest.mark.skipif", "pytest.mark.xfail", "pytest.skip",
                    "pytest.xfail", "unittest.skip", "unittest.skipIf", "unittest.skipUnless"):
            # Count canonical targets; duplicate Call/Attribute visits are consistent.
            skips.append(name)
    return assertions, raises, skips


def _is_test(path: str, old: str, new: str) -> bool:
    parts = Path(path).parts
    if Path(path).name.startswith("test") or Path(path).name.endswith("_test.py"):
        return True
    if any(part in ("tests", "test") for part in parts):
        return True
    for source in (old, new):
        tree = _syntax(source)
        if tree and any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                        n.name.startswith("test") for n in ast.walk(tree)):
            return True
        if "pytest" in source or "unittest" in source:
            return True
    return False


def _weakened(old: str, new: str) -> bool:
    old_asserts, old_raises, old_skips = _metrics(old)
    new_asserts, new_raises, new_skips = _metrics(new)
    if new_asserts < old_asserts or new_raises < old_raises:
        return True
    if any(new_skips.count(name) > old_skips.count(name) for name in set(new_skips)):
        return True
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines()))
    return any(line.startswith("-") and not line.startswith("---") and
               (line[1:].lstrip().startswith("assert ") or "pytest.raises" in line)
               for line in diff)


def check_patch_guard(repo_root: Path, base_manifest: list[dict] | None,
                      allowed_paths: list[str], protected_paths: list[str],
                      frozen_oracle_paths: list[str]) -> GuardResult:
    repo_root = Path(repo_root)
    try:
        tree_hash, manifest = compute_tree_hash(repo_root, allow_symlinks=False)
    except SymlinkEscapeError as exc:
        return GuardResult(False, ["SYMLINK_ESCAPE"], [], details={"error": str(exc)})
    current = {item["path"]: item for item in manifest}
    base = {item["path"]: item for item in base_manifest or []}
    changed = {name for name in base.keys() | current.keys()
               if base.get(name, {}).get("sha256") != current.get(name, {}).get("sha256")}
    git_paths = _git_paths(repo_root)
    if base_manifest is None:
        changed = git_paths
    else:
        # A snapshot may legitimately contain an already dirty/untracked file.
        # Git status is supplementary evidence, not a different baseline.
        changed |= {name for name in git_paths
                    if base.get(name, {}).get("sha256") != current.get(name, {}).get("sha256")}
    changed = sorted(changed)
    violations = []
    details = {"outside_allowed": [], "protected": [], "weakened_tests": []}
    for name in changed:
        if allowed_paths and not matches(name, allowed_paths):
            details["outside_allowed"].append(name)
        if (matches(name, protected_paths + frozen_oracle_paths) or
                Path(name).name == "conftest.py"):
            details["protected"].append(name)
        if not name.endswith(".py"):
            continue
        new = (repo_root / name).read_text(encoding="utf-8", errors="replace") if name in current else ""
        old = ""
        if name in base:
            item = base[name]
            blob = repo_root / ".dev-verify" / "blobs" / item["sha256"]
            if "content" in item:
                old = item["content"]
            elif blob.is_file() and not blob.is_symlink():
                data = blob.read_bytes()
                if sha256_bytes(data) != item["sha256"]:
                    raise ValueError("snapshot blob integrity mismatch")
                old = data.decode("utf-8", "replace")
            else:
                data = _git(repo_root, "show", f"HEAD:{name}")
                if sha256_bytes(data) != item["sha256"]:
                    if _is_test(name, "", new):
                        violations.append("BASELINE_CONTENT_UNAVAILABLE")
                    continue
                old = data.decode("utf-8", "replace")
        else:
            old = _git(repo_root, "show", f"HEAD:{name}").decode("utf-8", "replace")
        if _is_test(name, old, new) and _weakened(old, new):
            details["weakened_tests"].append(name)
        # HEAD diff also catches staged/dirty weakening when snapshot content is unavailable.
        if name in git_paths:
            head = _git(repo_root, "show", f"HEAD:{name}").decode("utf-8", "replace")
            head_matches_base = (base_manifest is None or name not in base or
                                 sha256_bytes(head.encode("utf-8")) == base[name]["sha256"])
            if head_matches_base and _is_test(name, head, new) and _weakened(head, new):
                if name not in details["weakened_tests"]:
                    details["weakened_tests"].append(name)
    for key, reason in (("outside_allowed", "OUTSIDE_ALLOWED_PATHS"),
                        ("protected", "PROTECTED_PATH_VIOLATION"),
                        ("weakened_tests", "TEST_WEAKENING_DETECTED")):
        if details[key]:
            violations.append(reason)
    return GuardResult(not violations, sorted(set(violations)), changed, tree_hash, details)
