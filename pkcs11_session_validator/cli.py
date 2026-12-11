"""Command line entry point for checks and a short deterministic demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .acceptance import print_summary, run_acceptance
from .models import KeyPurpose
from .guard import Pkcs11Guard


def _command_acceptance(args: argparse.Namespace) -> int:
    output = Path(args.output) if args.output else Path("artifacts/acceptance-report.json")
    report = run_acceptance(quick=args.quick, output_path=output)
    print_summary(report)
    print(f"report={output}")
    return 0 if report["overall_ok"] else 1


def _command_demo(_args: argparse.Namespace) -> int:
    guard = Pkcs11Guard()
    guard.bootstrap_cluster()
    key = guard.create_key(
        tenant_id="demo-tenant", label="demo-sign",
        purpose=KeyPurpose.SIGN, material=b"demo-key-material-0123456789",
    )
    session = guard.open_session(worker_id="demo-worker", tenant_id="demo-tenant")
    guard.login(session.session_id, principal="demo-operator")
    handle = guard.open_handle(session.session_id, key_version_id=key.key_version_id)
    result = guard.sign(session.session_id, handle, b"hello PKCS#11 generation guard")
    print(json.dumps({
        "session_id": session.session_id,
        "key_version_id": result.key_version_id,
        "generation": result.generation,
        "device_id": result.device_id,
        "signature_sha256_hex": result.output.hex(),
    }, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pkcs11_session_validator",
        description="Fenced PKCS#11 HSM session/handle/key-generation validator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    acceptance = subparsers.add_parser("acceptance", help="run all acceptance gates")
    acceptance.add_argument("--quick", action="store_true", help="smaller benchmark")
    acceptance.add_argument(
        "--output", default="artifacts/acceptance-report.json",
        help="JSON report path (default: artifacts/acceptance-report.json)",
    )
    acceptance.set_defaults(func=_command_acceptance)

    demo = subparsers.add_parser("demo", help="run a minimal successful signing demo")
    demo.set_defaults(func=_command_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:  # pragma: no cover
        return 0
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
