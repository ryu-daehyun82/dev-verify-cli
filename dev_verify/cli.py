"""Command-line interface; JSON is always a single stdout document."""

import argparse
import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path

from .gate import approve_change, verify_approval, verify_change
from .store import VerifyStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dev-verify")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    commands = parser.add_subparsers(dest="command", required=True)

    def options(item):
        item.add_argument("--repo", type=Path, default=Path.cwd())
        item.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        return item

    options(commands.add_parser("init"))
    options(commands.add_parser("snapshot"))
    change = commands.add_parser("change").add_subparsers(dest="action", required=True)
    create = options(change.add_parser("create"))
    create.add_argument("--title", required=True)
    create.add_argument("--risk", choices=[f"R{i}" for i in range(5)], required=True)
    create.add_argument("--allow", nargs="+", action="extend", default=[])
    create.add_argument("--protect", nargs="+", action="extend", default=[])
    oracle = commands.add_parser("oracle").add_subparsers(dest="action", required=True)
    freeze = options(oracle.add_parser("freeze"))
    freeze.add_argument("--change-id", required=True)
    freeze.add_argument("--test", nargs="+", action="extend", required=True)
    freeze.add_argument("--frozen-by", default="verifier")
    freeze.add_argument("--role", choices=["verifier", "implementer"], default="verifier")
    freeze.add_argument("--origin", choices=["PRE_IMPL", "POST_DIFF"], default="PRE_IMPL")
    verify = options(commands.add_parser("verify"))
    verify.add_argument("--change-id", required=True)
    verify.add_argument("--phase", choices=["PREFLIGHT", "RUNTIME"], default="RUNTIME")
    verify.add_argument("--wrapper-ok", action="store_true")
    verify.add_argument("--python")
    verify.add_argument("--candidate-hash-override")
    verify.add_argument("--oracle-hash-override")
    approve = options(commands.add_parser("approve"))
    approve.add_argument("--change-id", required=True)
    approve.add_argument("--approver", required=True)
    approve.add_argument("--scope", default="change")
    approval = options(commands.add_parser("verify-approval"))
    approval.add_argument("--change-id", required=True)
    approval.add_argument("--approval-id", required=True)
    adr = commands.add_parser("adr").add_subparsers(dest="action", required=True)
    add = options(adr.add_parser("add"))
    add.add_argument("--question", required=True)
    add.add_argument("--choice", required=True)
    add.add_argument("--rationale", required=True)
    add.add_argument("--change-id")
    add.add_argument("--supersedes")
    listing = options(adr.add_parser("list"))
    listing.add_argument("--change-id")
    return parser


def main(argv: list[str] | None = None) -> int:
    # Accept --json at any command depth, including between group and subcommand.
    tokens = list(sys.argv[1:] if argv is None else argv)
    json_mode = "--json" in tokens
    args = build_parser().parse_args([item for item in tokens if item != "--json"])
    try:
        with VerifyStore(args.repo) as store:
            if args.command == "init":
                data = {"status": "INITIALIZED", "db_path": str(store.db_path)}
            elif args.command == "snapshot":
                data = store.create_snapshot()
            elif args.command == "change":
                data = store.create_change(args.title, args.risk, args.allow, args.protect)
            elif args.command == "oracle":
                data = store.freeze_oracle(args.change_id, args.test, frozen_by=args.frozen_by,
                                           author_role=args.role, origin=args.origin)
            elif args.command == "verify":
                data = verify_change(store, args.change_id, gate_phase=args.phase,
                    python_exe=args.python, wrapper_reported_ok=args.wrapper_ok,
                    candidate_hash_override=args.candidate_hash_override,
                    oracle_hash_override=args.oracle_hash_override)
            elif args.command == "approve":
                data = approve_change(store, args.change_id, args.approver, args.scope)
            elif args.command == "verify-approval":
                data = asdict(verify_approval(store, args.change_id, args.approval_id))
            elif args.action == "add":
                data = store.add_adr(args.question, args.choice, args.rationale,
                                     change_id=args.change_id, supersedes_id=args.supersedes)
            else:
                data = {"adrs": store.list_adrs(args.change_id)}
        exit_code = 0
        if data.get("decision") in ("FAIL", "HOLD") or data.get("valid") is False:
            exit_code = 1
    except (ValueError, PermissionError, OSError, sqlite3.Error) as exc:
        data = {"status": "REJECTED", "error_type": type(exc).__name__, "error": str(exc)}
        exit_code = 2
    if json_mode:
        print(json.dumps(data, ensure_ascii=False, sort_keys=True))
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))
    return exit_code
