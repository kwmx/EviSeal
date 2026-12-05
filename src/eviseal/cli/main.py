"""Command-line entry point for the companion CLI (the eviseal program).

Commands:
    eviseal verify <zip> --policy <file> --signing-key <file> --store <dir>
                   [--checkpoint <file>]                              task SAE-3
    eviseal check-receipt <receipt> --zip <zip> --report <report>
                          --receiver-key <file>                       task FAI-9
    eviseal keys generate --key-id <id> --out <file>                  task FAI-1

verify signs the receipt with the receiving team's private key (--signing-key)
and commits to the receiver store (--store). The key's passphrase is read from
the EVISEAL_RECEIVER_KEY_PASSPHRASE environment variable, or asked for at the
terminal, and never taken as a command-line argument where it would show in the
shell history and process list.

Exit codes come from eviseal.core.results.ExitCode: 0 Accept, 3 Hold, 4 Reject,
1 when signing or storage fails (or a command is not built yet), 2 for a missing,
unreadable or oversized input. argparse also exits with 2 on bad arguments.

Owner: Saeed Alzahrani (@salza93)
Design: A4 section 3.5, view 05
"""

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from eviseal.cli import verifier
from eviseal.core.errors import EvisealError, NotBuiltError, UnsafeInputError
from eviseal.core.results import ExitCode

Handler = Callable[[argparse.Namespace], ExitCode]


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line, run one command and return its exit code."""
    args = build_parser().parse_args(argv)
    handler: Handler = args.handler
    try:
        return int(handler(args))
    except NotBuiltError as exc:
        print(exc, file=sys.stderr)
        return int(ExitCode.SERVICE_ERROR)
    except UnsafeInputError as exc:
        print(exc, file=sys.stderr)
        return int(ExitCode.INPUT_ERROR)
    except EvisealError as exc:
        # Signing, storage, key or record failures: report, publish nothing (A4 view 05).
        print(f"Service error: {exc}", file=sys.stderr)
        return int(ExitCode.SERVICE_ERROR)


def build_parser() -> argparse.ArgumentParser:
    """Define every eviseal command and its options."""
    parser = argparse.ArgumentParser(
        prog="eviseal", description="Verify eviSeal exports and check receipts offline."
    )
    commands = parser.add_subparsers(required=True, metavar="command")

    verify = commands.add_parser("verify", help="Verify an exported ZIP and decide.")
    verify.add_argument("zip", type=Path, help="The exported ZIP exactly as received.")
    verify.add_argument("--policy", type=Path, required=True, help="Receiver policy file.")
    verify.add_argument(
        "--signing-key", type=Path, required=True, help="Receiving team's private key file."
    )
    verify.add_argument(
        "--store", type=Path, required=True, help="Receiver store folder (state, archives, audit)."
    )
    verify.add_argument("--checkpoint", type=Path, help="Signed case checkpoint file.")
    verify.set_defaults(handler=_verify)

    receipt = commands.add_parser("check-receipt", help="Check a receipt against a ZIP and report.")
    receipt.add_argument("receipt", type=Path, help="Detached receipt file.")
    receipt.add_argument("--zip", type=Path, required=True, help="The ZIP the receipt names.")
    receipt.add_argument("--report", type=Path, required=True, help="The verification report.")
    receipt.add_argument(
        "--receiver-key", type=Path, required=True, help="Pinned receiver public key file."
    )
    receipt.set_defaults(handler=_not_built("FAI-9", "eviseal check-receipt"))

    keys = commands.add_parser("keys", help="Key management.").add_subparsers(
        required=True, metavar="action"
    )
    generate = keys.add_parser("generate", help="Create the receiver signing key.")
    generate.add_argument("--key-id", required=True, help="ID written into each receipt.")
    generate.add_argument("--out", type=Path, required=True, help="Where to write the key.")
    generate.set_defaults(handler=_not_built("FAI-1", "eviseal keys generate"))
    return parser


def _verify(args: argparse.Namespace) -> ExitCode:
    """Run the full receiver flow on one ZIP."""
    return verifier.run_verify(
        args.zip,
        policy_path=args.policy,
        signing_key_path=args.signing_key,
        store_dir=args.store,
        checkpoint_path=args.checkpoint,
    )


def _not_built(task_id: str, what: str) -> Handler:
    """Return a handler that reports an unfinished command."""

    def handler(_args: argparse.Namespace) -> ExitCode:
        raise NotBuiltError(task_id, what)

    return handler


if __name__ == "__main__":
    raise SystemExit(main())
