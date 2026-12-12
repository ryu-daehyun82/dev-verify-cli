"""Deterministic Unicode JSON and filesystem fingerprints."""

import hashlib
import json
import os
import unicodedata
from pathlib import Path

EXCLUDED_DIRS = {".git", ".dev-verify", "__pycache__", ".venv", "venv",
                 "node_modules", ".pytest_cache"}


def canonical_json(obj) -> str:
    def normalize(value):
        if isinstance(value, str):
            return unicodedata.normalize("NFC", value)
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                key = normalize(key)
                if key in result:
                    raise ValueError("duplicate key after NFC normalization")
                result[key] = normalize(item)
            return result
        return value
    return json.dumps(normalize(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_canonical(obj) -> str:
    return sha256_text(canonical_json(obj))


class SymlinkEscapeError(ValueError):
    """A link, escape, or cyclic link made the candidate unsafe to inspect."""


def compute_tree_hash(repo_root: Path, *, allow_symlinks: bool = False
                      ) -> tuple[str, list[dict]]:
    root = Path(os.path.abspath(repo_root))
    if root.is_symlink():
        if not allow_symlinks:
            raise SymlinkEscapeError("symlink forbidden: .")
    real_root = Path(os.path.realpath(root))
    if not real_root.is_dir():
        raise ValueError(f"repository is not a directory: {root}")
    files = []

    def visit(directory: Path, ancestors: frozenset[Path]):
        for path in sorted(directory.iterdir(), key=lambda p: p.name):
            rel = path.relative_to(root).as_posix()
            # Check the lexical entry BEFORE resolving or excluding it (P04).
            if path.is_symlink():
                if not allow_symlinks:
                    raise SymlinkEscapeError(f"symlink forbidden: {rel}")
                target = Path(os.path.realpath(path))
                if not target.is_relative_to(real_root):
                    raise SymlinkEscapeError(f"symlink escapes root: {rel}")
                if not target.exists():
                    raise SymlinkEscapeError(f"dangling symlink: {rel}")
            if path.name in EXCLUDED_DIRS and path.is_dir():
                continue
            target = Path(os.path.realpath(path))
            if not target.is_relative_to(real_root):
                raise SymlinkEscapeError(f"path escapes root: {rel}")
            if path.is_dir():
                if target in ancestors:
                    raise SymlinkEscapeError(f"cyclic symlink: {rel}")
                visit(path, ancestors | {target})
            elif path.is_file():
                files.append({"path": rel, "sha256": sha256_bytes(path.read_bytes())})
            else:
                raise ValueError(f"unsupported filesystem entry: {rel}")

    visit(root, frozenset({real_root}))
    files.sort(key=lambda item: item["path"])
    normalized_paths = [unicodedata.normalize("NFC", item["path"]) for item in files]
    if len(set(normalized_paths)) != len(normalized_paths):
        raise ValueError("duplicate filesystem path after NFC normalization")
    return sha256_canonical(files), files
