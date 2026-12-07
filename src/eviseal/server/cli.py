"""Admin commands for the central backend (the eviseal-server program).

Commands:
    serve           run the HTTP API with uvicorn
    db upgrade      apply database migrations
    keys generate   create the system or checkpoint signing key
    users create    add a user account
    cases create    add a case
    cases assign    give a user a role on a case
    cases unassign  take a role on a case away from a user
    checkpoints issue  sign a checkpoint for a case and write it to a file
    uploads cleanup    delete expired upload sessions and their staged bytes

Admin commands call the same services as the API, so they follow the same
rules. They act as "cli-operator", an administrator: anyone who can run
commands on the server already controls it. Passwords are read from a file or a
prompt, never from the command line. Run ``eviseal-server db upgrade`` first.

The server binds to 127.0.0.1 by default. Docker passes --host 0.0.0.0 inside
the container, and Compose publishes the port on 127.0.0.1 only.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (admin commands), docs/setup.md
"""

import argparse
import logging
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from eviseal.core import codec
from eviseal.core.clock import SystemClock
from eviseal.core.errors import ConflictError, EvisealError, InvalidRequestError, NotBuiltError
from eviseal.core.files import write_new_file
from eviseal.core.keys import KeyRole, create_key_files, read_passphrase
from eviseal.core.records import Role
from eviseal.core.secret_input import read_secret
from eviseal.server.config import get_settings
from eviseal.server.db.session import Database
from eviseal.server.services import cases as case_service
from eviseal.server.services import checkpoints, identity, uploads
from eviseal.server.services import recipients as recipient_service
from eviseal.server.services.cases import ASSIGNABLE_ROLES
from eviseal.server.services.context import Actor, RequestContext

# The actor recorded for admin commands. See the module docstring.
OPERATOR = Actor(username="cli-operator", is_admin=True)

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
    create_user = users.add_parser("create", help="Add a user account.")
    create_user.add_argument("--username", required=True, help="Sign-in name.")
    create_user.add_argument("--display-name", required=True, help="Name shown in the app.")
    create_user.add_argument(
        "--admin", action="store_true", help="Let this account manage users and cases."
    )
    create_user.add_argument(
        "--password-file", type=Path, help="Read the password from this file instead of asking."
    )
    create_user.set_defaults(handler=_users_create)

    cases = commands.add_parser("cases", help="Cases and team roles.").add_subparsers(
        required=True, metavar="action"
    )
    create_case = cases.add_parser("create", help="Add a case.")
    create_case.add_argument("--case-id", required=True, help="Case ID.")
    create_case.add_argument("--title", required=True, help="Case title.")
    create_case.set_defaults(handler=_cases_create)

    role_choices = sorted(role.value for role in ASSIGNABLE_ROLES)
    for action, help_text, handler in (
        ("assign", "Give a user a role on a case.", _cases_assign),
        ("unassign", "Take a role on a case away from a user.", _cases_unassign),
    ):
        command = cases.add_parser(action, help=help_text)
        command.add_argument("--case-id", required=True, help="Case ID.")
        command.add_argument("--username", required=True, help="User to change.")
        command.add_argument("--role", required=True, choices=role_choices, help="Case role.")
        command.set_defaults(handler=handler)

    recipient_commands = commands.add_parser(
        "recipients", help="Receiving teams a case's exports may go to."
    ).add_subparsers(required=True, metavar="action")
    add_recipient = recipient_commands.add_parser("add", help="Name a recipient for a case.")
    add_recipient.add_argument("--case-id", required=True, help="Case ID.")
    add_recipient.add_argument("--recipient-id", required=True, help="Recipient ID.")
    add_recipient.add_argument("--name", required=True, help="Recipient's name, for people.")
    add_recipient.add_argument(
        "--full-log",
        action="store_true",
        help="Allow this recipient the full case log, which every export carries.",
    )
    add_recipient.set_defaults(handler=_recipients_add)

    checkpoint_commands = commands.add_parser(
        "checkpoints", help="Case checkpoints."
    ).add_subparsers(required=True, metavar="action")
    issue = checkpoint_commands.add_parser(
        "issue", help="Sign a checkpoint for a case's current log tip."
    )
    issue.add_argument("--case-id", required=True, help="Case ID.")
    issue.add_argument(
        "--out", type=Path, required=True, help="File to write; deliver it apart from the ZIP."
    )
    issue.set_defaults(handler=_checkpoints_issue)

    upload_commands = commands.add_parser("uploads", help="Resumable uploads.").add_subparsers(
        required=True, metavar="action"
    )
    upload_commands.add_parser(
        "cleanup", help="Delete expired upload sessions and their staged bytes."
    ).set_defaults(handler=_uploads_cleanup)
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


def _users_create(args: argparse.Namespace) -> int:
    """Create a user account, asking for the password unless a file is given."""
    settings = get_settings()
    raw = read_secret(args.password_file, confirm=True, label=f"password for {args.username}")
    try:
        password = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidRequestError("The password is not valid UTF-8 text.") from exc
    with _database() as database:
        user = identity.create_user(
            database,
            _operator_context(),
            username=args.username,
            display_name=args.display_name,
            password=password,
            is_admin=args.admin,
            cost=settings.password_hash_cost,
        )
    kind = "administrator" if user.is_admin else "user"
    print(f"Created {kind} {user.username}.")
    return 0


def _recipients_add(args: argparse.Namespace) -> int:
    """Name a recipient for a case."""
    with _database() as database:
        recipient_service.add_recipient(
            database,
            _operator_context(),
            case_id=args.case_id,
            recipient_id=args.recipient_id,
            name=args.name,
            full_log_allowed=args.full_log,
        )
    allowed = "with" if args.full_log else "without"
    print(f"Named recipient {args.recipient_id} for case {args.case_id}, {allowed} the full log.")
    return 0


def _cases_create(args: argparse.Namespace) -> int:
    """Create a case."""
    with _database() as database:
        case_service.create_case(
            database, _operator_context(), case_id=args.case_id, title=args.title
        )
    print(f"Created case {args.case_id}.")
    return 0


def _cases_assign(args: argparse.Namespace) -> int:
    """Give a user a role on a case."""
    with _database() as database:
        case_service.assign_role(
            database,
            _operator_context(),
            case_id=args.case_id,
            username=args.username,
            role=Role(args.role),
        )
    print(f"{args.username} is now {args.role} on case {args.case_id}.")
    return 0


def _cases_unassign(args: argparse.Namespace) -> int:
    """Take a role on a case away from a user."""
    with _database() as database:
        case_service.remove_role(
            database,
            _operator_context(),
            case_id=args.case_id,
            username=args.username,
            role=Role(args.role),
        )
    print(f"{args.username} is no longer {args.role} on case {args.case_id}.")
    return 0


def _checkpoints_issue(args: argparse.Namespace) -> int:
    """Sign a checkpoint and write its canonical JSON to a new file."""
    # Check first, so a refused file does not leave an issued checkpoint behind.
    if args.out.exists():
        raise ConflictError(f"{args.out} already exists and is never overwritten.")
    settings = get_settings()
    with _database() as database:
        signed = checkpoints.issue_checkpoint(database, settings, SystemClock(), args.case_id)
    write_new_file(args.out, codec.canonicalize(signed))
    print(
        f"Wrote the checkpoint for case {signed.case_id} at entry {signed.entry_number} "
        f"to {args.out}."
    )
    return 0


def _uploads_cleanup(_args: argparse.Namespace) -> int:
    """Delete expired upload sessions; safe to run from cron at any time."""
    settings = get_settings()
    with _database() as database:
        removed = uploads.purge_expired(database, settings, SystemClock())
    print(f"Removed {removed} expired upload session(s).")
    return 0


@contextmanager
def _database() -> Iterator[Database]:
    """Open the configured database for one command and close it afterwards."""
    database = Database.from_settings(get_settings())
    try:
        yield database
    finally:
        database.dispose()


def _operator_context() -> RequestContext:
    """Return the context admin commands act under."""
    return RequestContext(actor=OPERATOR)


if __name__ == "__main__":
    raise SystemExit(main())
