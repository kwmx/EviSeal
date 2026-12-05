"""Admin commands for the central backend (the eviseal-server program).

Commands:
    serve           run the HTTP API with uvicorn
    db upgrade      apply database migrations
    keys generate   create the system or checkpoint signing key
    users create    add a pilot user account             (task FAI-3)
    cases create    add a case and assign its team       (task FAI-3)

Admin commands call the same services as the API, so they cannot skip a
permission check. Unfinished commands exit with code 1 and name their task.

The server binds to 127.0.0.1 by default. Docker passes --host 0.0.0.0 inside
the container, and Compose publishes the port on 127.0.0.1 only.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (admin commands), docs/setup.md
"""

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from eviseal.core.errors import EvisealError, NotBuiltError
from eviseal.core.keys import KeyRole, create_key_files, read_passphrase
from eviseal.server.config import get_settings

Handler = Callable[[argparse.Namespace], int]


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line, run one command and return its exit code."""
    args = build_parser().parse_args(argv)
    handler: Handler = args.handler
    try:
        return handler(args)
    except NotBuiltError as exc:
        print(exc, file=sys.stderr)
        return 1
    except EvisealError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130


def build_parser() -> argparse.ArgumentParser:
    """Define every eviseal-server command and its options."""
    parser = argparse.ArgumentParser(prog="eviseal-server", description="eviSeal backend admin.")
    commands = parser.add_subparsers(required=True, metavar="command")

    serve = commands.add_parser("serve", help="Run the HTTP API.")
    serve.add_argument("--host", default="127.0.0.1", help="Address to bind (default 127.0.0.1).")
    serve.add_argument("--port", type=int, default=8000, help="Port to bind (default 8000).")
    serve.add_argument("--reload", action="store_true", help="Restart on code changes (dev only).")
    serve.set_defaults(handler=_serve)

    db = commands.add_parser("db", help="Database tasks.").add_subparsers(
        required=True, metavar="action"
    )
    db.add_parser("upgrade", help="Apply all pending migrations.").set_defaults(handler=_db_upgrade)

    keys = commands.add_parser("keys", help="Key management.").add_subparsers(
        required=True, metavar="action"
    )
    generate = keys.add_parser("generate", help="Create a server signing key pair.")
    generate.add_argument(
        "--role",
        required=True,
        choices=[KeyRole.SYSTEM.value, KeyRole.CHECKPOINT.value],
        help="system signs records; checkpoint signs case checkpoints.",
    )
    generate.add_argument("--key-id", required=True, help="ID written into every signed record.")
    generate.add_argument("--out", type=Path, required=True, help="Private key file to create.")
    generate.add_argument(
        "--public-out", type=Path, required=True, help="Public key file to create and share."
    )
    generate.add_argument(
        "--passphrase-file", type=Path, help="Read the passphrase from this file instead of asking."
    )
    generate.set_defaults(handler=_keys_generate)

    users = commands.add_parser("users", help="User accounts.").add_subparsers(
        required=True, metavar="action"
    )
    users.add_parser("create", help="Add a pilot user.").set_defaults(
        handler=_not_built("FAI-3", "eviseal-server users create")
    )

    cases = commands.add_parser("cases", help="Cases and teams.").add_subparsers(
        required=True, metavar="action"
    )
    cases.add_parser("create", help="Add a case and assign its team.").set_defaults(
        handler=_not_built("FAI-3", "eviseal-server cases create")
    )
    return parser


def _serve(args: argparse.Namespace) -> int:
    """Run uvicorn with the app factory until interrupted."""
    import uvicorn  # Imported here so other commands start without loading the web stack.

    settings = get_settings()
    logging.basicConfig(level=settings.log_level)
    uvicorn.run(
        "eviseal.server.api.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=settings.log_level.lower(),
    )
    return 0


def _db_upgrade(_args: argparse.Namespace) -> int:
    """Apply Alembic migrations up to the latest revision."""
    from alembic import command
    from alembic.config import Config

    config_path = Path.cwd() / "alembic.ini"
    if not config_path.is_file():
        print("Run this command from the folder that contains alembic.ini.", file=sys.stderr)
        return 2
    command.upgrade(Config(str(config_path)), "head")
    return 0


def _keys_generate(args: argparse.Namespace) -> int:
    """Create a server key pair and say where it went."""
    passphrase = read_passphrase(args.passphrase_file, confirm=True)
    key = create_key_files(args.key_id, KeyRole(args.role), args.out, args.public_out, passphrase)
    print(f"Created {key.role} key {key.key_id}: private {args.out}, public {args.public_out}.")
    return 0


def _not_built(task_id: str, what: str) -> Handler:
    """Return a handler that reports an unfinished command."""

    def handler(_args: argparse.Namespace) -> int:
        raise NotBuiltError(task_id, what)

    return handler


if __name__ == "__main__":
    raise SystemExit(main())
