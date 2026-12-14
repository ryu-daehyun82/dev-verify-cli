# dev-verify-cli v1.3

[![CI](https://github.com/ryu-daehyun82/dev-verify-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/ryu-daehyun82/dev-verify-cli/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[한국어](README.md) | **English**

A local development verification CLI built with the Python standard library. It binds
candidate files, frozen oracle tests, actual pytest observations and approval evidence
to hashes in an append-only SQLite ledger.

## Why use it?

A green test run alone does not identify the exact candidate or oracle it verified.
This CLI records PASS/FAIL/HOLD decisions and preserves earlier failures so that
approval can be checked against the files currently on disk.

## Installation

Python 3.11 or later. Run from the repository root:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -e ".[dev]"
```

The runtime core has no third-party dependencies. The interpreter used to execute
verification must have pytest and the candidate project's test dependencies installed.
Verification does not require a network connection.

## Quick start

```bash
python -m dev_verify --help
mkdir -p out/candidate
python -m dev_verify init --repo out/candidate --json
python -m dev_verify snapshot --repo out/candidate --json
```

For an existing candidate repository, prepare oracle tests before taking the snapshot,
then create a change with allowed and protected paths. Use the IDs returned by each
command in subsequent calls. The complete command sequence is in the Korean README.

Commands: `init`, `snapshot`, `change create`, `oracle freeze`, `verify`, `approve`,
`verify-approval`, `adr add` and `adr list`. `--json` works before or after commands.
`--allow`, `--protect` and `--test` accept multiple values and repeated options.
`verify` defaults to phase `RUNTIME` and the current Python interpreter.
Exit codes: success/PASS/valid approval `0`; FAIL/HOLD/invalid approval `1`;
input, permission or repository errors `2`. Successful commands and runtime rejections
emit one JSON object; argparse syntax errors use stderr and exit code `2`.

## Decisions and storage

- `.dev-verify/verify.db` stores snapshots, changes, frozen oracles, runs, gate decisions,
  approvals and ADRs. SQLite triggers reject updates/deletions of runs, decisions and
  approvals. ADRs are superseded by appending records rather than editing them.
- `.dev-verify/blobs/` keeps snapshot content for test-weakening comparisons even
  outside Git. Hashes are checked when reading. Hashing and protected path comparisons
  normalize names to NFC while recorded paths preserve their spelling; collisions
  after normalization are rejected.
- Links are rejected by default. The optional Python symlink mode still rejects cycles
  and links leaving the root. Runtime directories are excluded from hashing.
- Snapshot bytes and Git status/diff distinguish new changes from a previously dirty
  working tree. The tool does not create commits or push.
- Oracle/protected paths and every `conftest.py` are protected. Patch inspection checks
  allowed paths, added skips/xfails and removed assertions or `pytest.raises` calls.
  Unavailable baseline content fails conservatively.
- Actual pytest runs produce JUnit XML. Collection errors, abnormal termination,
  timeouts and missing/broken reports produce ERROR/HOLD. External pytest plugin
  autoloading and inherited `PYTEST_ADDOPTS` are blocked.
- Failures and policy violations take priority. Stale hashes, raised risk, incomplete
  execution, skipped required checks and unresolved earlier HOLDs block approval.
  Completed non-executable R0 documentation changes can pass static checks without tests.
- An earlier failure or HOLD for the same change, phase, candidate hash and oracle hash
  remains blocking after a green rerun. There is no ledger rewrite/reset command;
  review the evidence and create a new candidate/oracle or change.
- Candidate and oracle hashes are checked before and after execution. Run history and
  gate recording are serialized in a SQLite write transaction. Approval requires the
  latest runtime PASS and is revalidated against current files and evidence.

## Structure

- `dev_verify/cli.py`, `__main__.py`: command-line entry points.
- `store.py`, `hashing.py`: SQLite ledger, snapshots and hashes.
- `runner.py`, `patch_guard.py`, `gate.py`, `risk.py`: execution, inspection and decisions.
- `tests/`: falsification checks and the complete CLI flow.

## Tests and results

```bash
python -m pytest -q
```

On 2026-12-12, Python 3.11.17: **76 passed** (fresh virtual environment after
`pip install -e ".[dev]"`). CI is configured for Python 3.11–3.14; those other versions were not
verified locally.

Tests use real files, SQLite and pytest subprocesses. The CLI end-to-end test initializes
a temporary Git repository, freezes an oracle, rejects weakened tests, verifies a valid
change, approves it and rejects approval after file drift. Temporary repositories live
under `.test-tmp/` and are removed; no commits are created.

## Limitations

Roles are command-line values, not authentication. Candidate tests execute with the
current user's permissions; subprocess execution is not an OS sandbox. AST and line
checks cannot prove the absence of every semantic weakening and may reject assertion
replacement conservatively. SQLite triggers do not protect against a user who can
replace the database or remove its triggers. Before/after hashing is not atomic
filesystem isolation against hostile concurrent replacement.

## Related Projects

| Repository | Role |
|---|---|
| [`dev-verify-core`](https://github.com/ryu-daehyun82/dev-verify-core) | Standalone verification core with AST analysis, FTS5 RAG, Logic IR simulation and FastAPI boundary |
| [`aica-orchestrator`](https://github.com/ryu-daehyun82/aica-orchestrator) | AI execution governance kernel with signed permits, bounded budgets and guarded runners |
| [`llm-safety-guard`](https://github.com/ryu-daehyun82/llm-safety-guard) | Multi-layer LLM safety guards, constitution policy engine, WriteGate and Context Trust Gate |

## License

[MIT](LICENSE). Copyright (c) 2026 dany.
