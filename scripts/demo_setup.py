"""Set up a ready-to-use eviSeal pilot demo in one step: the stack, one case and its team.

Run it from the repository root with the project's virtual environment active
(docs/setup.md):

    python scripts/demo_setup.py

It creates only what is missing, so running it again is safe:

1. `.env` with a random database password, copied from `.env.example`.
2. The server's signing keys and their passphrase file in `var/keys`.
3. The Docker stack (`docker compose up --build -d`), then it waits for the backend.
4. The database migrations.
5. Four demo accounts with random passwords: an administrator, a seizing
   officer, a team lead and an investigator.
6. One case with those three people on its team, and one named recipient
   that may receive the full case log.

The usernames and passwords go to `var/demo/accounts.md`, which Git ignores and
only you can read. They are never printed. A second run keeps the passwords of
accounts it made before. `--local` runs steps 4 to 6 against a backend started
outside Docker, on whatever database `EVISEAL_DATABASE_URL` names, and writes
its accounts to `var/demo/accounts-local.md` instead.

Demo data only. Never use these accounts or this script with real evidence.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/setup.md (a demo in one step), docs/architecture.md (admin commands)
"""

import argparse
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

REPO: Final = Path(__file__).resolve().parents[1]
ENV_FILE: Final = Path(".env")
ENV_EXAMPLE: Final = Path(".env.example")
KEY_DIR: Final = Path("var/keys")
PASSPHRASE_FILE: Final = KEY_DIR / "server-keys.passphrase"
# Role, key ID, private file and public file of each server key (docs/setup.md).
SERVER_KEYS: Final = (
    ("system", "system-2026", "system.key", "system.pub.json"),
    ("checkpoint", "checkpoint-2026", "checkpoint.key", "checkpoint.pub.json"),
)
ACCOUNTS_FILE: Final = Path("var/demo/accounts.md")
# A local backend has its own database, so its accounts get their own file.
LOCAL_ACCOUNTS_FILE: Final = Path("var/demo/accounts-local.md")
HEALTH_URL: Final = "http://127.0.0.1:8000/health"
FRONTEND_URL: Final = "http://localhost:8501"
# docker compose exec without a terminal (-T), so a password can be piped in.
IN_CONTAINER: Final = ("docker", "compose", "exec", "-T", "backend", "eviseal-server")
# token_urlsafe(15) gives 20 characters; the backend accepts 12 to 256.
PASSWORD_BYTES: Final = 15
BACKEND_WAIT_SECONDS: Final = 180

# A table row of the accounts file: | `username` | name | duty | `password` |
ACCOUNT_ROW: Final = re.compile(r"^\| `([^`]+)` \|.*\| `([^`]+)` \|$")


class SetupError(Exception):
    """A step failed; the message says which one and what to do."""


@dataclass(frozen=True)
class Account:
    """One demo account and its role on the demo case."""

    username: str
    display_name: str
    role: str | None
    duty: str
    admin: bool = False


ACCOUNTS: Final = (
    Account("admin", "Demo Admin", None, "Administrator: manages users and cases", admin=True),
    Account(
        "officer.one",
        "Olivia Officer",
        "seizing_officer",
        "Seizing officer: uploads and registers evidence",
    ),
    Account("leader.one", "Layla Leader", "leader", "Team lead: approves or refuses requests"),
    Account(
        "investigator.one",
        "Ivan Investigator",
        "investigator",
        "Investigator: requests access, download or export, and exports",
    ),
)


@dataclass(frozen=True)
class Demo:
    """The case the demo sets up and the recipient its exports may go to."""

    case_id: str = "case-demo-001"
    title: str = "Pilot demo case"
    recipient_id: str = "receiving-lab"
    recipient_name: str = "Receiving lab"


type Runner = Callable[[Sequence[str], bytes | None], subprocess.CompletedProcess[bytes]]


def run_command(command: Sequence[str], stdin: bytes | None) -> subprocess.CompletedProcess[bytes]:
    """Run one command from the repository root and capture its output.

    Without input, stdin is empty, so a command that would wait for a
    passphrase or confirmation fails instead of hanging.
    """
    return subprocess.run(  # noqa: S603 - commands are built by this script, never from input
        list(command),
        cwd=REPO,
        input=stdin if stdin is not None else b"",
        capture_output=True,
        check=False,
    )


def local_server_command() -> str:
    """The eviseal-server program of the active environment."""
    beside = Path(sys.executable).with_name("eviseal-server")
    for candidate in (beside, beside.with_suffix(".exe")):
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("eviseal-server")
    if found is None:
        raise SetupError(
            "eviseal-server is not installed here. Activate the project's virtual "
            "environment first (docs/setup.md, First-time setup)."
        )
    return found


@dataclass(frozen=True)
class Outcome:
    """What one admin command did: created something, or found it there already."""

    created: bool
    message: str


class Server:
    """Runs eviseal-server admin commands, in the backend container or locally."""

    def __init__(self, prefix: Sequence[str], *, in_container: bool, run: Runner) -> None:
        """Wrap ``prefix``, the command that starts eviseal-server."""
        self._prefix = tuple(prefix)
        self._in_container = in_container
        self._run = run

    def call(self, *args: str, stdin: bytes | None = None, keep_existing: bool = True) -> Outcome:
        """Run one admin command. Something that exists already is not an error.

        Raises:
            SetupError: If the command fails for any other reason, or at all
                when ``keep_existing`` is False.
        """
        result = self._run([*self._prefix, *args], stdin)
        text = (result.stdout + result.stderr).decode("utf-8", errors="replace").strip()
        if result.returncode == 0:
            return Outcome(created=True, message=text)
        # The admin commands refuse a duplicate with exit 1 and "already" in the message.
        if keep_existing and result.returncode == 1 and "already" in text:
            return Outcome(created=False, message=text.removeprefix("Error: "))
        raise SetupError(f"eviseal-server {' '.join(args[:2])} failed: {text}")

    def create_user(self, account: Account, password: str) -> Outcome:
        """Create ``account`` with ``password``, which never appears on a command line."""
        args = ["users", "create", "--username", account.username]
        args += ["--display-name", account.display_name]
        if account.admin:
            args.append("--admin")
        if self._in_container:
            # The container is Linux, so /dev/stdin is always there.
            return self.call(*args, "--password-file", "/dev/stdin", stdin=password.encode())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "password"
            path.write_text(password, encoding="utf-8")
            path.chmod(0o600)
            return self.call(*args, "--password-file", str(path))


def new_password() -> str:
    """A random demo password."""
    return secrets.token_urlsafe(PASSWORD_BYTES)


def write_private(path: Path, text: str) -> None:
    """Write ``text`` to a file only its owner can read (where the system allows it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600, exist_ok=True)
    path.chmod(0o600)
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Steps 1 and 2: .env and the server keys
# ---------------------------------------------------------------------------


def ensure_env(root: Path) -> bool:
    """Create .env from .env.example with a random database password.

    An existing .env keeps its password, because the database volume was
    created with it. Only an empty one is filled in.

    Returns:
        True if this call wrote .env.
    """
    env = root / ENV_FILE
    if env.exists():
        text = env.read_text(encoding="utf-8")
        if re.search(r"^POSTGRES_PASSWORD=\S", text, re.MULTILINE):
            return False
    else:
        text = (root / ENV_EXAMPLE).read_text(encoding="utf-8")
    filled, count = re.subn(
        r"^POSTGRES_PASSWORD=.*$",
        f"POSTGRES_PASSWORD={secrets.token_hex(32)}",
        text,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise SetupError(f"{ENV_FILE} has no POSTGRES_PASSWORD line to fill in.")
    write_private(env, filled)
    return True


def ensure_keys(root: Path, run: Runner, server: Callable[[], str]) -> list[str]:
    """Create the passphrase file and any missing server key with the local eviseal-server.

    ``server`` finds the local eviseal-server; it is asked only when a key is missing,
    so a rerun needs no virtual environment.

    Returns:
        The key IDs this call created.

    Raises:
        SetupError: If a key exists without its passphrase file, or a key fails.
    """
    passphrase = root / PASSPHRASE_FILE
    existing = [name for _, _, name, _ in SERVER_KEYS if (root / KEY_DIR / name).exists()]
    if existing and not passphrase.exists():
        raise SetupError(
            f"{KEY_DIR} holds {', '.join(existing)} but not the passphrase file that "
            "decrypts them. Restore it, or move the keys away to create new ones."
        )
    if not passphrase.exists():
        write_private(passphrase, secrets.token_urlsafe(32))
    created = []
    for role, key_id, private, public in SERVER_KEYS:
        if (root / KEY_DIR / private).exists():
            continue
        result = run(
            [
                server(), "keys", "generate", "--role", role, "--key-id", key_id,
                "--out", str(KEY_DIR / private), "--public-out", str(KEY_DIR / public),
                "--passphrase-file", str(PASSPHRASE_FILE),
            ],
            None,
        )  # fmt: skip
        if result.returncode != 0:
            message = (result.stdout + result.stderr).decode("utf-8", errors="replace").strip()
            raise SetupError(f"Creating the {role} key failed: {message}")
        created.append(key_id)
    return created


# ---------------------------------------------------------------------------
# Step 3: the stack
# ---------------------------------------------------------------------------


def start_stack() -> None:
    """Build and start the Docker stack, showing Docker's own progress."""
    if shutil.which("docker") is None:
        raise SetupError("Docker is not installed or not on PATH (docs/setup.md, Requirements).")
    started = subprocess.run(
        ["docker", "compose", "up", "--build", "-d"],  # noqa: S607 - docker from PATH, as in docs
        cwd=REPO,
        check=False,
    )
    if started.returncode != 0:
        raise SetupError("docker compose up failed; its output is above.")


def wait_for_backend(url: str = HEALTH_URL, seconds: int = BACKEND_WAIT_SECONDS) -> None:
    """Wait until the backend answers its health check.

    Raises:
        SetupError: If it does not answer within ``seconds``.
    """
    deadline = time.monotonic() + seconds
    while True:
        try:
            with urllib.request.urlopen(url, timeout=5) as reply:  # noqa: S310 - fixed local URL
                if reply.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        if time.monotonic() >= deadline:
            raise SetupError(
                f"The backend did not answer {url} within {seconds} s. "
                "Check `docker compose logs backend`."
            )
        time.sleep(2)


# ---------------------------------------------------------------------------
# Steps 4 to 6: migrations, accounts, the case and its team
# ---------------------------------------------------------------------------


def known_passwords(path: Path) -> dict[str, str]:
    """Passwords an earlier run wrote to the accounts file, by username."""
    if not path.exists():
        return {}
    found = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = ACCOUNT_ROW.match(line.strip())
        if match:
            found[match.group(1)] = match.group(2)
    return found


@dataclass(frozen=True)
class Seeded:
    """Each account's password (None if unknown) and a line per step for the summary."""

    passwords: dict[str, str | None]
    log: list[str]


def seed(server: Server, demo: Demo, earlier: dict[str, str]) -> Seeded:
    """Create the accounts, the case, its team and its recipient, keeping what exists."""
    passwords: dict[str, str | None] = {}
    log = []
    for account in ACCOUNTS:
        password = new_password()
        outcome = server.create_user(account, password)
        if outcome.created:
            passwords[account.username] = password
            log.append(f"Created account {account.username}.")
        else:
            passwords[account.username] = earlier.get(account.username)
            log.append(f"Kept account {account.username}: {outcome.message}")

    case = ["--case-id", demo.case_id]
    steps = [["cases", "create", *case, "--title", demo.title]]
    steps += [
        ["cases", "assign", *case, "--username", account.username, "--role", account.role]
        for account in ACCOUNTS
        if account.role is not None
    ]
    recipient = ["--recipient-id", demo.recipient_id, "--name", demo.recipient_name]
    steps.append(["recipients", "add", *case, *recipient, "--full-log"])
    for step in steps:
        outcome = server.call(*step)
        log.append(outcome.message if outcome.created else f"Kept: {outcome.message}")
    return Seeded(passwords=passwords, log=log)


def accounts_text(demo: Demo, passwords: dict[str, str | None]) -> str:
    """The accounts file: who is who on the demo case, and their passwords."""
    lines = [
        "# Demo accounts",
        "",
        f"Test accounts for the pilot demo at {FRONTEND_URL}. Never reuse these passwords, and "
        "never use these accounts with real evidence. `docker compose down -v` deletes them "
        "with the rest of the demo data.",
        "",
        f"Case `{demo.case_id}` ({demo.title}). Named recipient `{demo.recipient_id}`, "
        "allowed the full case log.",
        "",
        "| Username | Name | On the demo case | Password |",
        "| --- | --- | --- | --- |",
    ]
    for account in ACCOUNTS:
        password = passwords.get(account.username)
        shown = f"`{password}`" if password else "unknown: made before this script kept it"
        lines.append(
            f"| `{account.username}` | {account.display_name} | {account.duty} | {shown} |"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# The whole run
# ---------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Read the command line."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--case-id", default=Demo.case_id, help="ID of the demo case")
    parser.add_argument("--title", default=Demo.title, help="title of the demo case")
    where = parser.add_mutually_exclusive_group()
    where.add_argument(
        "--local",
        action="store_true",
        help="set up a backend run outside Docker (migrations, accounts and case only)",
    )
    where.add_argument(
        "--no-start",
        action="store_true",
        help="use the Docker stack as it runs now instead of building and starting it",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None, run: Runner = run_command) -> int:
    """Set up the demo; return 0, or 1 with a message if a step failed."""
    options = parse_args(argv)
    demo = Demo(case_id=options.case_id, title=options.title)
    try:
        if options.local:
            server = Server([local_server_command()], in_container=False, run=run)
        else:
            if ensure_env(REPO):
                print(f"Wrote {ENV_FILE} with a new database password.")
            created_keys = ensure_keys(REPO, run, local_server_command)
            if created_keys:
                print(f"Created server keys {', '.join(created_keys)} in {KEY_DIR}.")
                if sys.platform.startswith("linux"):
                    # The container user (UID 10001) cannot read files this user owns
                    # with mode 600, and only the operator may give them away.
                    raise SetupError(
                        "On Linux the container user must own the new keys before the stack "
                        "starts. Run this, then run the script again:\n"
                        "  sudo chown 10001:10001 var/keys/system.key var/keys/checkpoint.key "
                        "var/keys/server-keys.passphrase"
                    )
            if not options.no_start:
                start_stack()
            wait_for_backend()
            server = Server(IN_CONTAINER, in_container=True, run=run)

        accounts_file = LOCAL_ACCOUNTS_FILE if options.local else ACCOUNTS_FILE
        # A failed migration stops the run, whatever its message says.
        server.call("db", "upgrade", keep_existing=False)
        print("Database is up to date.")
        seeded = seed(server, demo, known_passwords(REPO / accounts_file))
        for line in seeded.log:
            print(line)
        write_private(REPO / accounts_file, accounts_text(demo, seeded.passwords))
    except SetupError as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        return 1

    print(f"\nThe demo is ready. Sign in at {FRONTEND_URL}.")
    print(f"Usernames and passwords are in {accounts_file.as_posix()}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
