"""Command-line entry point for the companion CLI (the eviseal program).

Commands:
    eviseal verify <zip> --policy <file> --signing-key <file> --store <dir>
                   [--checkpoint <file>]                              task SAE-3
    eviseal check-receipt <receipt> --zip <zip> --report <report>
                          --receiver-key <file> [--case-id <id>]
                          [--transfer-id <id>]                        task FAI-9
    eviseal keys generate --key-id <id> --out <file> --public-out <file>

verify signs the receipt with the receiving team's private key (--signing-key)
and commits to the receiver store (--store). The key's passphrase is read from
the EVISEAL_RECEIVER_KEY_PASSPHRASE environment variable, or asked for at the
terminal, and never taken as a command-line argument where it would show in the
shell history and process list.

Exit codes come from eviseal.core.results.ExitCode, and docs/records.md has
the full rules. 0 is Accept, 3 Hold and 4 Reject. 2 means an input is missing,
unreadable, too large, cut off while being frozen, malformed or invalid: the
ZIP, the policy file, a trusted key file, the receiver key file with its
passphrase and role, or the command line (argparse also exits with 2). 1 means
signing the receipt or committing to the store failed after the inputs were
accepted, or the command is not built yet. Neither 1 nor 2 publishes a report
or receipt. A checkpoint problem never ends a run, and a fully read ZIP with
unsafe content is Reject with a receipt. Ctrl+C exits with 130.
check-receipt uses 0 for a valid receipt, 4 for an invalid one and 2 for an
input error (eviseal.cli.check_receipt).

Owner: Saeed Alzahrani (@salza93)
Design: A4 section 3.5, view 05
"""

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from eviseal.cli import verifier
from eviseal.cli.check_receipt import run_check_receipt
from eviseal.core.errors import EvisealError, NotBuiltError, UnsafeInputError
from eviseal.core.keys import KeyRole, create_key_files, read_passphrase
from eviseal.core.results import ExitCode

# Commands return a process exit code. verify returns an ExitCode, which is an int.
Handler = Callable[[argparse.Namespace], int]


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
    except KeyboardInterrupt:
        # Ctrl+C, for example at a passphrase prompt. Nothing was published.
        print("Stopped.", file=sys.stderr)
        return 130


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
    receipt.add_argument("--case-id", help="Also require the receipt to name this case.")
    receipt.add_argument("--transfer-id", help="Also require the receipt to name this transfer.")
    receipt.set_defaults(handler=_check_receipt)

    keys = commands.add_parser("keys", help="Key management.").add_subparsers(
        required=True, metavar="action"
    )
    generate = keys.add_parser("generate", help="Create the receiving team's key pair.")
    generate.add_argument("--key-id", required=True, help="ID written into each receipt.")
    generate.add_argument("--out", type=Path, required=True, help="Private key file to create.")
    generate.add_argument(
        "--public-out", type=Path, required=True, help="Public key file to create and share."
    )
    generate.add_argument(
        "--passphrase-file", type=Path, help="Read the passphrase from this file instead of asking."
    )
    generate.set_defaults(handler=_keys_generate)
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


def _check_receipt(args: argparse.Namespace) -> ExitCode:
    """Check a detached receipt against a ZIP and report."""
    return run_check_receipt(
        args.receipt,
        zip_path=args.zip,
        report_path=args.report,
        receiver_key_path=args.receiver_key,
        case_id=args.case_id,
        transfer_id=args.transfer_id,
    )


def _keys_generate(args: argparse.Namespace) -> int:
    """Create the receiver key pair and say where it went."""
    passphrase = read_passphrase(args.passphrase_file, confirm=True)
    key = create_key_files(args.key_id, KeyRole.RECEIVER, args.out, args.public_out, passphrase)
    print(f"Created receiver key {key.key_id}: private {args.out}, public {args.public_out}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
