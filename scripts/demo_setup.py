"""Set up a ready-to-use eviSeal pilot demo in one step: the stack, one case and its team.

Run it from the repository root with any Python 3.12 or later:

    python scripts/demo_setup.py

On Windows, `py scripts/demo_setup.py` works too. Nothing else needs setting
up first: if this Python lacks eviSeal, the script creates `.venv`, installs
eviSeal into it, and carries on in that environment. Later runs use `.venv`
on their own, so activating it is optional.

It creates only what is missing, so running it again is safe:

1. `.env` with a random database password, copied from `.env.example`.
2. The server's signing keys and their passphrase file in `var/keys`.
3. The Docker stack (`docker compose up --build -d`), then it waits for the
   backend. It checks Docker first. If Docker Desktop is installed but
   stopped, it starts it, and if Docker's settings name a credential helper
   this terminal can't find, it runs Docker without it, since the demo's
   images are public. If Docker still fails, it says what went wrong, what it
   tried and how to fix it, then asks whether to set up the demo without
   Docker instead (as `--local` does). Answering no stops the script, so you
   can fix Docker and run it again.
4. The database migrations.
5. Four demo accounts with random passwords: an administrator, a seizing
   officer, a team lead and an investigator.
6. One case with those three people on its team, and one named recipient
   that may receive the full case log.
7. Two test images, registered in the case by the seizing officer: the
   synthetic 8 MiB ext4 image from fixtures/ext4_image.py, and the ext4
   partition of NIST CFReDS DFR-15, downloaded from NIST and checked against
   its pinned SHA-256 values. It also builds `var/demo/images/try-me.ext4`
   (scripts/try_me_image.py) to upload by hand, without registering it.

The usernames and passwords go to `var/demo/accounts.md`, which Git ignores and
only you can read. They are never printed. A second run keeps the passwords of
accounts it made before, and skips an image the case already holds.
`scripts/show_inventory.py` then prints the files eviSeal listed in each image.

`--no-images` skips step 7, and with it the download. `--local` runs the demo
without Docker: it creates the keys, sets up the accounts and the case on the
database `EVISEAL_DATABASE_URL` names (SQLite under `var` by default),
registers DFR-15, and runs the backend and the web app until you press Ctrl+C.
Its accounts go to `var/demo/accounts-local.md`. With `--no-start` as well, it
only sets up and starts nothing.

Demo data only. Never use these accounts or this script with real evidence.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/setup.md (a demo in one step), docs/demo.md, docs/architecture.md (admin commands)
"""

# Annotations stay unevaluated, so an older Python can read this file far enough
# to say which Python the demo needs (see bootstrap).
from __future__ import annotations

import argparse
import atexit
import bz2
import contextlib
import hashlib
import importlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, BinaryIO, Final

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    Runner = Callable[[Sequence[str], bytes | None], subprocess.CompletedProcess[bytes]]
    Capture = Callable[[Sequence[str]], subprocess.CompletedProcess[bytes]]
    Streamer = Callable[[Sequence[str]], tuple[int, str]]
    Opener = Callable[[str], BinaryIO]
    Asker = Callable[[str], str]

REPO: Final = Path(__file__).resolve().parents[1]
ENV_FILE: Final = Path(".env")
ENV_EXAMPLE: Final = Path(".env.example")
KEY_DIR: Final = Path("var/keys")
PASSPHRASE_NAME: Final = "server-keys.passphrase"  # noqa: S105 - a file name
PASSPHRASE_FILE: Final = KEY_DIR / PASSPHRASE_NAME
# Role, key ID, private file and public file of each server key (docs/setup.md).
SERVER_KEYS: Final = (
    ("system", "system-2026", "system.key", "system.pub.json"),
    ("checkpoint", "checkpoint-2026", "checkpoint.key", "checkpoint.pub.json"),
)
# The settings that point a backend outside Docker at its key files (docs/setup.md).
KEY_SETTINGS: Final = (
    ("EVISEAL_SYSTEM_KEY_FILE", "system.key"),
    ("EVISEAL_CHECKPOINT_KEY_FILE", "checkpoint.key"),
    ("EVISEAL_KEY_PASSPHRASE_FILE", PASSPHRASE_NAME),
)
# A local backend's keys when this user can't read var/keys: on Linux those belong
# to the container user once the Docker setup has run.
LOCAL_KEY_DIR: Final = Path("var/keys-local")
ACCOUNTS_FILE: Final = Path("var/demo/accounts.md")
# A local backend has its own database, so its accounts get their own file.
LOCAL_ACCOUNTS_FILE: Final = Path("var/demo/accounts-local.md")
LOG_DIR: Final = Path("var/demo/logs")
HEALTH_URL: Final = "http://127.0.0.1:8000/health"
FRONTEND_URL: Final = "http://localhost:8501"
FRONTEND_HEALTH_URL: Final = "http://127.0.0.1:8501/_stcore/health"
FRONTEND_APP: Final = "src/eviseal/frontend/app.py"
BACKEND_PORT: Final = 8000
FRONTEND_PORT: Final = 8501
# docker compose exec without a terminal (-T), so a password can be piped in.
IN_CONTAINER: Final = ("docker", "compose", "exec", "-T", "backend", "eviseal-server")
API_URL: Final = "http://127.0.0.1:8000"
IMAGES_DIR: Final = Path("var/demo/images")
# The image Compose builds for the backend service; it has e2fsprogs and The Sleuth Kit.
BACKEND_IMAGE: Final = "eviseal-backend"
SYNTHETIC_IMAGE: Final = Path("fixtures/generated/ext4/synthetic-8mib.ext4")
TRY_ME_IMAGE: Final = IMAGES_DIR / "try-me.ext4"
DFR15_PARTITION: Final = IMAGES_DIR / "dfr-15-ext.dd"
DFR15_ARCHIVE: Final = IMAGES_DIR / "dfr-15-ext.dd.bz2"
DFR15_URL: Final = "https://cfreds-archive.nist.gov/dfr-images/dfr-15-ext.dd.bz2"
# The download's size and SHA-256, as A3 recorded them (kwmx/eviSeal-A3,
# docs/windows-harness.md). fixtures/dfr15.py pins the partition's SHA-256.
DFR15_ARCHIVE_BYTES: Final = 2_277_791
DFR15_ARCHIVE_SHA256: Final = "522d8c46e5875d9b18b09d9b932c9f0a2603d92b3902ff9df97859c010097ef1"
DOWNLOAD_TIMEOUT_SECONDS: Final = 60
USER_AGENT: Final = "eviseal-demo-setup/1.0"
COPY_CHUNK: Final = 1024 * 1024
# The account that registers the images: uploads need a seizing officer on the case.
IMAGE_OFFICER: Final = "officer.one"
COVERAGE_WORDS: Final = {
    "complete": "indexed",
    "incomplete": "coverage incomplete",
    "opaque": "not indexed",
}
# token_urlsafe(15) gives 20 characters; the backend accepts 12 to 256.
PASSWORD_BYTES: Final = 15
BACKEND_WAIT_SECONDS: Final = 180
FRONTEND_WAIT_SECONDS: Final = 90

# The Python and packages the demo needs, and where the script installs them.
MIN_PYTHON: Final = (3, 12)
VENV_DIR: Final = Path(".venv")
CONSTRAINTS: Final = Path("requirements/constraints.txt")
INSTALL_TARGET: Final = ".[server,frontend]"
NEEDED_MODULES: Final = ("eviseal", "fastapi", "uvicorn", "sqlalchemy", "httpx", "streamlit")
# Set when the script runs itself again in .venv, so it never loops.
BOOTSTRAP_FLAG: Final = "EVISEAL_DEMO_BOOTSTRAPPED"
# Asks this script, run by another Python, what that Python lacks (see bootstrap).
CHECK_OPTION: Final = "--check-environment"
PYTHON_DOWNLOAD_URL: Final = "https://www.python.org/downloads/"

DOCKER_DOWNLOAD_URL: Final = "https://www.docker.com/products/docker-desktop/"
DOCKER_INFO: Final = ("docker", "info", "--format", "{{.OSType}}")
COMPOSE_UP: Final = ("docker", "compose", "up", "--build", "-d")
# How long to wait for Docker Desktop to start, and for one docker command to answer.
DOCKER_START_SECONDS: Final = 180
DOCKER_COMMAND_SECONDS: Final = 60
# docker compose up runs again only after a fix, so this bounds the fixes tried.
STACK_ATTEMPTS: Final = 3
OUTPUT_TAIL_LINES: Final = 300
# The parts of Docker's settings that name credential helpers or saved sign-ins.
CREDENTIAL_KEYS: Final = ("credsStore", "credHelpers", "auths")
UNKNOWN_FIX: Final = (
    "Read Docker's message above. docs/demo.md lists common problems under "
    '"If something goes wrong".'
)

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


def output_text(result: subprocess.CompletedProcess[bytes]) -> str:
    """A finished command's output and errors as text."""
    return (result.stdout + result.stderr).decode("utf-8", errors="replace").strip()


def local_server_command() -> str:
    """The eviseal-server program of the active environment."""
    beside = Path(sys.executable).with_name("eviseal-server")
    for candidate in (beside, beside.with_suffix(".exe")):
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("eviseal-server")
    if found is None:
        raise SetupError(
            "eviseal-server is not installed in this Python. Run the script with any "
            "Python 3.12 or later and without --no-start, and it installs eviSeal into "
            f"{VENV_DIR} itself."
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
        text = output_text(result)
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
# Before anything else: a Python that has eviSeal
# ---------------------------------------------------------------------------


def venv_python(root: Path) -> Path:
    """The Python inside the demo's virtual environment."""
    if os.name == "nt":
        return root / VENV_DIR / "Scripts" / "python.exe"
    return root / VENV_DIR / "bin" / "python"


def missing_here(root: Path) -> list[str]:
    """What this Python lacks for the demo; an empty list means it can run it.

    eviSeal must come from this folder, so an install from another copy
    counts as missing.
    """
    missing = [name for name in NEEDED_MODULES if importlib.util.find_spec(name) is None]
    if sys.version_info < MIN_PYTHON:
        missing.append("Python 3.12")
    if "eviseal" not in missing:
        spec = importlib.util.find_spec("eviseal")
        source = (root / "src").resolve()
        if spec is None or spec.origin is None or source not in Path(spec.origin).resolve().parents:
            missing.append("eviseal from this folder")
    return missing


def capture_command(command: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    """Run a check command quietly, with a time limit, and capture what it says.

    A command that is missing or hangs gives a failed result instead of an error.
    """
    try:
        return subprocess.run(  # noqa: S603 - commands are built by this script
            list(command),
            cwd=REPO,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=DOCKER_COMMAND_SECONDS,
        )
    except subprocess.TimeoutExpired:
        message = f"{command[0]} did not answer within {DOCKER_COMMAND_SECONDS} s."
        return subprocess.CompletedProcess(list(command), 124, b"", message.encode())
    except OSError as error:
        return subprocess.CompletedProcess(list(command), 127, b"", str(error).encode())


def venv_missing(python: Path, capture: Capture = capture_command) -> list[str]:
    """What the Python at ``python`` lacks, asked by running this script there."""
    result = capture([str(python), str(Path(__file__).resolve()), CHECK_OPTION])
    if result.returncode != 0:
        # A Python too old to read this file, or a broken environment.
        return ["Python 3.12"]
    text = result.stdout.decode("utf-8", errors="replace").strip()
    return [part for part in text.split(",") if part]


def find_python(capture: Capture = capture_command) -> str:
    """A Python 3.12 or later on this computer, to create the virtual environment with.

    Raises:
        SetupError: If there is none.
    """
    check = "import sys; print(sys.executable); print(sys.version_info >= (3, 12))"
    candidates = [["py", "-3"]] if shutil.which("py") else []
    candidates += [
        [f"python3.{minor}"] for minor in (14, 13, 12) if shutil.which(f"python3.{minor}")
    ]
    candidates += [["python3"], ["python"]]
    for command in candidates:
        result = capture([*command, "-c", check])
        lines = result.stdout.decode("utf-8", errors="replace").splitlines()
        if result.returncode == 0 and lines[-1:] == ["True"]:
            return lines[0]
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    raise SetupError(
        f"The demo needs Python 3.12 or later, and this is Python {version}. Install a newer "
        f"one from {PYTHON_DOWNLOAD_URL}, then run the script again."
    )


def bootstrap(argv: Sequence[str]) -> int | None:
    """Make sure the demo runs on Python 3.12 or later with eviSeal from this folder.

    If this Python can't run it, the script uses `.venv`: it creates it if it is
    missing, installs eviSeal into it if needed, and runs itself again there.

    Returns:
        None if this Python can run the demo, or the exit code of the run in `.venv`.

    Raises:
        SetupError: If there is no Python 3.12 or later, or installing fails.
    """
    if "-h" in argv or "--help" in argv or not missing_here(REPO):
        return None
    if os.environ.get(BOOTSTRAP_FLAG):
        raise SetupError(
            f"{VENV_DIR} still lacks {', '.join(missing_here(REPO))} after installing. "
            f"Delete the {VENV_DIR} folder and run the script again."
        )
    python = venv_python(REPO)
    if not python.exists():
        base = sys.executable if sys.version_info >= MIN_PYTHON else find_python()
        print(f"Creating a virtual environment in {VENV_DIR} for the demo.", flush=True)
        created = subprocess.run([base, "-m", "venv", str(REPO / VENV_DIR)], check=False)  # noqa: S603
        if created.returncode != 0:
            raise SetupError(f"Creating {VENV_DIR} failed; the error is above.")
    missing = venv_missing(python)
    if "Python 3.12" in missing:
        raise SetupError(
            f"{VENV_DIR} uses a Python older than 3.12, or is broken. Delete the {VENV_DIR} "
            "folder and run the script again."
        )
    if missing:
        print(
            f"Installing eviSeal and what it needs into {VENV_DIR}. This happens once and "
            "takes a few minutes.",
            flush=True,
        )
        install = [
            str(python), "-m", "pip", "install", "--disable-pip-version-check",
            "-c", CONSTRAINTS.as_posix(), "-e", INSTALL_TARGET,
        ]  # fmt: skip
        if subprocess.run(install, cwd=REPO, check=False).returncode != 0:  # noqa: S603
            raise SetupError(
                "Installing eviSeal failed; pip's output is above. Check the internet "
                "connection, then run the script again."
            )
    print(f"Carrying on with the Python in {VENV_DIR}.", flush=True)
    again = [str(python), str(Path(__file__).resolve()), *argv]
    environment = {**os.environ, BOOTSTRAP_FLAG: "1"}
    if os.name != "nt":
        # Become the run in .venv, so a signal sent to this process reaches the
        # one that stops the backend and the web app.
        os.chdir(REPO)
        os.execve(python, again, environment)  # noqa: S606 - the .venv Python, no shell
    # Windows has no exec: wait for the run in .venv instead. Ctrl+C, Ctrl+Break and
    # closing the window reach every process in the console, so it stops on its own.
    process = subprocess.Popen(again, cwd=REPO, env=environment)  # noqa: S603
    while True:
        try:
            return process.wait()
        except KeyboardInterrupt:
            # The run in .venv gets Ctrl+C too and stops its programs; wait for it.
            continue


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


def ensure_keys(
    root: Path, run: Runner, server: Callable[[], str], *, key_dir: Path = KEY_DIR
) -> list[str]:
    """Create the passphrase file and any missing server key with the local eviseal-server.

    ``server`` finds the local eviseal-server; it is asked only when a key is missing,
    so a rerun needs no virtual environment.

    Returns:
        The key IDs this call created.

    Raises:
        SetupError: If a key exists without its passphrase file, or a key fails.
    """
    passphrase_file = key_dir / PASSPHRASE_NAME
    passphrase = root / passphrase_file
    existing = [name for _, _, name, _ in SERVER_KEYS if (root / key_dir / name).exists()]
    if existing and not passphrase.exists():
        raise SetupError(
            f"{key_dir.as_posix()} holds {', '.join(existing)} but not the passphrase file that "
            "decrypts them. Restore it, or move the keys away to create new ones."
        )
    if not passphrase.exists():
        write_private(passphrase, secrets.token_urlsafe(32))
    created = []
    for role, key_id, private, public in SERVER_KEYS:
        if (root / key_dir / private).exists():
            continue
        result = run(
            [
                server(), "keys", "generate", "--role", role, "--key-id", key_id,
                "--out", str(key_dir / private), "--public-out", str(key_dir / public),
                "--passphrase-file", str(passphrase_file),
            ],
            None,
        )  # fmt: skip
        if result.returncode != 0:
            raise SetupError(f"Creating the {role} key failed: {output_text(result)}")
        created.append(key_id)
    return created


# ---------------------------------------------------------------------------
# Step 3: the stack, and what to do when Docker fails
# ---------------------------------------------------------------------------


class DockerError(SetupError):
    """Docker could not run the stack, even after the fixes this script knows."""

    def __init__(self, summary: str, fix: str | None = None, details: str = "") -> None:
        """Say what went wrong, how to fix it by hand if known, and Docker's own words."""
        super().__init__(summary)
        self.summary = summary
        self.fix = fix
        self.details = details


@dataclass(frozen=True)
class KnownProblem:
    """A Docker failure this script recognizes from what Docker printed."""

    key: str
    summary: str
    fix: str


# What each known failure prints, checked in this order: a permission error mentions
# the daemon too, and a credential error comes with a failed download.
DOCKER_PATTERNS: Final = (
    ("credentials", r"docker-credential-|error getting credentials|credentials store"),
    ("permission", r"permission denied.*docker|access is denied"),
    (
        "daemon",
        r"cannot connect to the docker daemon|is the docker daemon running|error during connect"
        r"|failed to connect to the docker api"
        r"|dockerdesktoplinuxengine|docker_engine|docker\.sock: connect",
    ),
    (
        "port",
        r"port is already allocated|address already in use|only one usage of each socket address"
        r"|ports are not available",
    ),
    ("rate_limit", r"toomanyrequests|pull rate limit"),
    (
        "network",
        r"tls handshake timeout|i/o timeout|no such host|temporary failure in name resolution"
        r"|dial tcp|net/http: request canceled",
    ),
    ("disk", r"no space left on device|not enough space on the disk"),
    ("wsl", r"wsl ?2? (installation is incomplete|kernel|needs updating|is not installed)"),
    (
        "windows_containers",
        r"no matching manifest for windows|image operating system \"linux\" cannot be used",
    ),
    (
        "compose",
        r"'compose' is not a docker command|unknown command:? \"?docker compose"
        r"|unknown shorthand flag: 'd' in -d",
    ),
)


def known_problems(platform: str, config_file: Path) -> dict[str, KnownProblem]:
    """What each known failure means and how to fix it by hand, on ``platform``."""
    if platform == "win32":
        engine = "Start Docker Desktop and wait until it says the engine is running"
        permission = "Add your account to the docker-users group, then sign out and back in"
    elif platform == "darwin":
        engine = "Start Docker Desktop and wait until it says the engine is running"
        permission = "Restart Docker Desktop, and check that your account may use it"
    else:
        engine = "Start Docker with sudo systemctl start docker"
        permission = (
            "Add yourself to the docker group with sudo usermod -aG docker $USER, "
            "then log out and back in"
        )
    again = "then run the script again."
    quote = path_quote_entry(platform)
    if quote is not None:
        credentials_fix = (
            f"PATH has an unmatched double quote in the entry {quote}. Docker can't see any "
            "folder after it, including its own tools folder. Remove the stray quote under "
            "Environment Variables in System Properties, then open a new terminal."
        )
    else:
        credentials_fix = (
            "Open a new terminal, or restart Docker Desktop, so PATH includes Docker's tools. "
            f'If that doesn\'t help, delete the "credsStore" line from {config_file}. The '
            "demo's images are public and need no sign-in."
        )
    problems = (
        KnownProblem(
            "credentials",
            "Docker can't run the credential helper named in its settings, so it can't "
            "download images.",
            credentials_fix,
        ),
        KnownProblem("permission", "This account isn't allowed to use Docker.", f"{permission}."),
        KnownProblem(
            "daemon", "Docker is installed, but its engine isn't running.", f"{engine}, {again}"
        ),
        KnownProblem(
            "port",
            f"A port the demo needs ({BACKEND_PORT} or {FRONTEND_PORT}) is already in use.",
            f"Stop the program using it, or an earlier demo with docker compose down, {again}",
        ),
        KnownProblem(
            "rate_limit",
            "Docker Hub refused the download: this network has pulled too many images.",
            f"Sign in with docker login, or wait an hour, {again}",
        ),
        KnownProblem(
            "network",
            "Docker couldn't download an image.",
            "Check the internet connection, and Docker's proxy settings if you use a proxy, "
            f"{again}",
        ),
        KnownProblem(
            "disk",
            "Docker ran out of disk space.",
            f"Free some space, for example with docker system prune, {again}",
        ),
        KnownProblem(
            "wsl",
            "Docker Desktop needs WSL 2, and it isn't ready.",
            f"Run wsl --update in PowerShell, restart Docker Desktop, {again}",
        ),
        KnownProblem(
            "windows_containers",
            "Docker is running Windows containers, and the demo's images are Linux images.",
            "Right-click the Docker Desktop icon in the taskbar and choose Switch to Linux "
            f"containers, wait until the engine is running, {again}",
        ),
        KnownProblem(
            "compose",
            "This Docker has no Compose v2 (the docker compose command).",
            "Update Docker Desktop, or on Linux install the docker-compose-plugin package, "
            f"{again}",
        ),
    )
    return {problem.key: problem for problem in problems}


def diagnose(output: str, platform: str, config_file: Path) -> KnownProblem | None:
    """The known failure ``output`` shows, if any."""
    lowered = output.lower()
    for key, pattern in DOCKER_PATTERNS:
        if re.search(pattern, lowered):
            return known_problems(platform, config_file)[key]
    return None


def docker_config_file() -> Path:
    """Docker's settings file, which may name a credential helper."""
    folder = os.environ.get("DOCKER_CONFIG")
    return (Path(folder) if folder else Path.home() / ".docker") / "config.json"


def read_docker_config(path: Path) -> dict[str, Any]:
    """Docker's settings, or nothing if the file is missing or unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def credential_helpers(config: dict[str, Any]) -> list[str]:
    """The credential helpers Docker's settings name, such as ``desktop``."""
    names: list[str] = []
    store = config.get("credsStore")
    helpers = config.get("credHelpers")
    candidates = [store, *(helpers.values() if isinstance(helpers, dict) else [])]
    for name in candidates:
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def unique_paths(paths: Sequence[Path]) -> list[Path]:
    """``paths`` without repeats, in order."""
    seen: list[Path] = []
    for path in paths:
        if path not in seen:
            seen.append(path)
    return seen


def windows_program_dirs() -> list[Path]:
    """Where Windows installs programs, for everyone and for this user."""
    names = [os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"), r"C:\Program Files"]
    folders = [Path(name) for name in names if name]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        folders.append(Path(local) / "Programs")
    return unique_paths(folders)


def docker_tool_dirs(platform: str) -> list[Path]:
    """Where Docker Desktop or Docker Engine keeps docker and its credential helpers."""
    if platform == "win32":
        folders = [
            folder / "Docker" / "Docker" / "resources" / "bin" for folder in windows_program_dirs()
        ]
        program_data = os.environ.get("PROGRAMDATA")
        if program_data:
            folders.append(Path(program_data) / "DockerDesktop" / "version-bin")
    elif platform == "darwin":
        folders = [
            Path("/Applications/Docker.app/Contents/Resources/bin"),
            Path.home() / ".docker" / "bin",
            Path("/usr/local/bin"),
            Path("/opt/homebrew/bin"),
        ]
    else:
        folders = [
            Path("/opt/docker-desktop/bin"),
            Path.home() / ".docker" / "bin",
            Path("/usr/local/bin"),
            Path("/usr/bin"),
        ]
    return unique_paths(folders)


def has_program(folder: Path, name: str) -> bool:
    """Whether ``folder`` holds the program ``name`` (with .exe on Windows)."""
    return any((folder / f"{name}{suffix}").is_file() for suffix in ("", ".exe"))


def prepend_path(folder: Path) -> None:
    """Put ``folder`` first on PATH for this run and the commands it starts."""
    os.environ["PATH"] = f"{folder}{os.pathsep}{os.environ.get('PATH', '')}"


def launch_docker_desktop(platform: str) -> str | None:
    """Start Docker Desktop if it is installed; say what was done, or None if it can't be."""
    if platform == "win32":
        for folder in windows_program_dirs():
            app = folder / "Docker" / "Docker" / "Docker Desktop.exe"
            if app.is_file():
                flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                )
                subprocess.Popen(  # noqa: S603 - a fixed program path
                    [str(app)],
                    creationflags=flags,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                )
                return f"Started Docker Desktop ({app})."
        return None
    if platform == "darwin":
        for app in (Path("/Applications/Docker.app"), Path.home() / "Applications" / "Docker.app"):
            if app.is_dir():
                subprocess.run(["open", "-a", str(app)], capture_output=True, check=False)  # noqa: S603, S607
                return "Started Docker Desktop."
        return None
    if Path("/opt/docker-desktop").is_dir() and shutil.which("systemctl"):
        subprocess.run(
            ["systemctl", "--user", "start", "docker-desktop"],  # noqa: S607
            capture_output=True,
            check=False,
        )
        return "Started Docker Desktop with systemctl --user start docker-desktop."
    return None


def wait_for_engine(seconds: int, capture: Capture = capture_command) -> bool:
    """Wait until Docker's engine answers; False if it doesn't within ``seconds``."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if capture(DOCKER_INFO).returncode == 0:
            return True
        time.sleep(3)
    return False


def unmatched_quote_entry(path: str, separator: str = ";") -> str | None:
    """The PATH entry where an unmatched double quote starts, if PATH has one.

    On Windows, programs written in Go, such as docker and its plugins, read
    everything after such a quote as one entry. They then can't find a program
    in any folder after it, while Windows itself and Python still can.
    """
    if path.count('"') % 2 == 0:
        return None
    quotes = 0
    for entry in path.split(separator):
        quotes += entry.count('"')
        if quotes % 2:
            return entry
    return None


def path_quote_entry(platform: str) -> str | None:
    """The PATH entry with an unmatched quote, on Windows, where it hides folders from Docker."""
    if platform != "win32":
        return None
    return unmatched_quote_entry(os.environ.get("PATH", ""))


def helper_folder(name: str, platform: str) -> Path | None:
    """The folder that holds the credential helper ``name``, if it is anywhere."""
    program = f"docker-credential-{name}"
    for folder in docker_tool_dirs(platform):
        if has_program(folder, program):
            return folder
    found = shutil.which(program)
    return Path(found).parent if found else None


@dataclass
class DockerFixer:
    """Tries the fixes this script knows for a failing Docker, each at most once.

    A fix changes only this run: PATH or DOCKER_CONFIG in this process, which
    the Docker commands it starts inherit, or starting Docker Desktop. Docker's
    own settings file is never edited. ``tried`` lists what was done, for the
    report if Docker still fails.
    """

    platform: str = field(default_factory=lambda: sys.platform)
    config_file: Path = field(default_factory=docker_config_file)
    tried: list[str] = field(default_factory=list)
    used: dict[str, int] = field(default_factory=dict)

    def apply(self, key: str) -> bool:
        """Try the next fix for the known problem ``key``; True if Docker may work now.

        A problem can have more than one fix, tried in turn, each once.
        """
        fixes: dict[str, tuple[Callable[[], bool], ...]] = {
            "credentials": (self.put_helpers_first, self.drop_credential_helper),
            "daemon": (self.start_engine,),
        }
        steps = fixes.get(key, ())
        while self.used.get(key, 0) < len(steps):
            fix = steps[self.used.get(key, 0)]
            self.used[key] = self.used.get(key, 0) + 1
            if fix():
                return True
        return False

    def helpers(self) -> list[str]:
        """The credential helpers Docker's settings name."""
        return credential_helpers(read_docker_config(self.config_file))

    def helpers_hidden(self) -> bool:
        """Whether Docker may fail to find a credential helper its settings name.

        That is when this terminal can't find one, or when PATH has an unmatched
        quote, which hides folders from Docker but not from Python.
        """
        names = self.helpers()
        if not names:
            return False
        missing = any(shutil.which(f"docker-credential-{n}") is None for n in names)
        return missing or path_quote_entry(self.platform) is not None

    def put_helpers_first(self) -> bool:
        """Put the folder of each credential helper first on PATH, where Docker finds it.

        Docker Desktop keeps its helper in its tools folder. A terminal opened
        before Docker was installed has no PATH entry for it, and an unmatched
        quote earlier in PATH hides the entry from Docker.
        """
        names = self.helpers()
        found = [helper_folder(name, self.platform) for name in names]
        folders = [folder for folder in found if folder is not None]
        if not names or len(folders) != len(names):
            return False
        for folder in unique_paths(folders):
            prepend_path(folder)
        where = ", ".join(str(folder) for folder in unique_paths(folders))
        note = (
            f"Put {where} first on PATH for this run, because Docker's credential helper is there."
        )
        quote = path_quote_entry(self.platform)
        if quote is not None:
            note += (
                f" PATH has an unmatched double quote in {quote}, which hides later folders "
                "from Docker."
            )
        self.tried.append(note)
        return True

    def drop_credential_helper(self) -> bool:
        """Run Docker with a copy of its settings that names no credential helper.

        The demo's images are public, so Docker needs no sign-in to get them.
        Docker's own settings file stays as it is.
        """
        config = read_docker_config(self.config_file)
        if not any(key in config for key in CREDENTIAL_KEYS):
            return False
        folder = Path(tempfile.mkdtemp(prefix="eviseal-docker-"))
        atexit.register(shutil.rmtree, folder, ignore_errors=True)
        kept = {key: value for key, value in config.items() if key not in CREDENTIAL_KEYS}
        # Docker looks for plugins such as Compose beside its settings file too, so
        # the copy points back at that folder.
        plugins = self.config_file.parent / "cli-plugins"
        if plugins.is_dir():
            extra = kept.get("cliPluginsExtraDirs")
            kept["cliPluginsExtraDirs"] = [
                *(extra if isinstance(extra, list) else []),
                str(plugins),
            ]
        (folder / "config.json").write_text(json.dumps(kept, indent=2), encoding="utf-8")
        # Docker contexts (such as Docker Desktop's) live beside the settings file.
        contexts = self.config_file.parent / "contexts"
        if contexts.is_dir():
            shutil.copytree(contexts, folder / "contexts")
        os.environ["DOCKER_CONFIG"] = str(folder)
        self.tried.append(
            f"Ran Docker with a copy of {self.config_file} that leaves out the credential "
            "helper. The demo's images are public, so Docker needs no sign-in to get them."
        )
        return True

    def start_engine(self) -> bool:
        """Start Docker Desktop and wait for its engine."""
        started = launch_docker_desktop(self.platform)
        if started is None:
            return False
        self.tried.append(started)
        minutes = DOCKER_START_SECONDS // 60
        print(f"{started} Waiting up to {minutes} minutes for its engine.")
        if wait_for_engine(DOCKER_START_SECONDS):
            print("Docker is running.")
            return True
        self.tried.append(f"Waited {minutes} minutes, but Docker's engine still didn't answer.")
        return False


def as_problem(problem: KnownProblem | None, what: str, output: str, *, shown: bool) -> DockerError:
    """The report for a failed Docker command. ``shown`` says its output is on screen already."""
    if problem is not None:
        return DockerError(problem.summary, problem.fix)
    details = "" if shown else "\n".join(output.splitlines()[-15:])
    return DockerError(f"{what} failed, with an error this script doesn't know.", None, details)


def docker_preflight(fixer: DockerFixer, capture: Capture = capture_command) -> None:
    """Check that Docker is there and running, fixing what this script can.

    Raises:
        DockerError: If Docker can't run the stack.
    """
    if shutil.which("docker") is None:
        folder = next(
            (d for d in docker_tool_dirs(fixer.platform) if has_program(d, "docker")), None
        )
        if folder is None:
            raise DockerError(
                "Docker isn't installed, or this terminal can't find it.",
                f"Install Docker Desktop from {DOCKER_DOWNLOAD_URL} (on Linux, Docker Engine), "
                "start it, then run the script again.",
            )
        prepend_path(folder)
        fixer.tried.append(f"Added {folder} to PATH for this run, because Docker is there.")
    info = capture(DOCKER_INFO)
    if info.returncode != 0:
        output = output_text(info)
        problem = diagnose(output, fixer.platform, fixer.config_file)
        # docker info fails mostly because the engine is stopped, so start it when unsure.
        unsure = problem is None or problem.key == "daemon"
        if not (unsure and fixer.apply("daemon")):
            raise as_problem(problem, "docker info", output, shown=False)
        info = capture(DOCKER_INFO)
    if info.returncode == 0 and output_text(info).lower() == "windows":
        problem = known_problems(fixer.platform, fixer.config_file)["windows_containers"]
        raise DockerError(problem.summary, problem.fix)
    # Fix a hidden credential helper now, instead of after a failed download.
    if fixer.helpers_hidden():
        fixer.apply("credentials")
    compose = capture(("docker", "compose", "version"))
    if compose.returncode != 0:
        problem = known_problems(fixer.platform, fixer.config_file)["compose"]
        raise DockerError(problem.summary, problem.fix)


def show(text: str) -> None:
    """Print ``text`` as it comes, even where the console can't show every character."""
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        sys.stdout.write(text.encode(encoding, errors="replace").decode(encoding))
    sys.stdout.flush()


def run_streamed(command: Sequence[str]) -> tuple[int, str]:
    """Run a command, showing its output as it comes; return its exit code and the end of it."""
    tail: deque[str] = deque(maxlen=OUTPUT_TAIL_LINES)
    try:
        process = subprocess.Popen(  # noqa: S603 - commands are built by this script
            list(command),
            cwd=REPO,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
    except OSError as error:
        return 127, str(error)
    stream: IO[bytes] | None = process.stdout
    if stream is not None:
        for raw in stream:
            line = raw.decode("utf-8", errors="replace")
            show(line)
            tail.append(line)
    return process.wait(), "".join(tail)


def start_stack(fixer: DockerFixer, stream: Streamer = run_streamed) -> None:
    """Build and start the Docker stack, showing Docker's progress.

    A failure this script knows a fix for gets the fix and another try.

    Raises:
        DockerError: If the stack doesn't start.
    """
    problem: KnownProblem | None = None
    output = ""
    for attempt in range(STACK_ATTEMPTS):
        if attempt:
            print("Running docker compose up again.")
        code, output = stream(COMPOSE_UP)
        if code == 0:
            return
        problem = diagnose(output, fixer.platform, fixer.config_file)
        if problem is None or not fixer.apply(problem.key):
            break
    raise as_problem(problem, "docker compose up", output, shown=True)


def answers(url: str) -> bool:
    """Whether a local service answers ``url`` with 200."""
    try:
        with urllib.request.urlopen(url, timeout=5) as reply:  # noqa: S310 - fixed local URL
            return bool(reply.status == 200)
    except (urllib.error.URLError, OSError):
        return False


def wait_for_backend(url: str = HEALTH_URL, seconds: int = BACKEND_WAIT_SECONDS) -> None:
    """Wait until the backend answers its health check.

    Raises:
        SetupError: If it does not answer within ``seconds``.
    """
    deadline = time.monotonic() + seconds
    while not answers(url):
        if time.monotonic() >= deadline:
            raise SetupError(f"The backend did not answer {url} within {seconds} s.")
        time.sleep(2)


def wait_for_stack(capture: Capture = capture_command) -> None:
    """Wait for the backend container, and show its log if it never answers.

    Raises:
        DockerError: If the backend doesn't answer.
    """
    try:
        wait_for_backend()
    except SetupError as error:
        logs = capture(("docker", "compose", "logs", "--no-color", "--tail", "40", "backend"))
        raise DockerError(
            "The stack started, but the backend never answered its health check.",
            "Read the backend's log above and fix what it names. Then stop the stack with "
            "docker compose down and run the script again.",
            output_text(logs),
        ) from error


def report_docker_problem(problem: DockerError, tried: Sequence[str]) -> None:
    """Say what went wrong with Docker, what this script tried and how to fix it."""
    lines = ["", "Docker couldn't start the demo.", f"What went wrong: {problem.summary}"]
    if problem.details:
        lines.append("Docker said:")
        lines += [f"  {line}" for line in problem.details.splitlines()]
    if tried:
        lines.append("What this script tried:")
        lines += [f"  - {step}" for step in tried]
    lines.append(f"How to fix it: {problem.fix or UNKNOWN_FIX}")
    print("\n".join(lines), file=sys.stderr)


def ask_to_run_locally(ask: Asker | None) -> bool | None:
    """Ask whether to set up the demo without Docker; None when nobody can answer."""
    if ask is None:
        if not sys.stdin.isatty():
            return None
        ask = input
    try:
        answer = ask(
            "\nSet up the demo without Docker instead? It runs on this computer with a "
            "SQLite database. [y/N] "
        )
    except EOFError:
        return None
    return answer.strip().lower() in {"y", "yes"}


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


def seed(
    server: Server,
    demo: Demo,
    earlier: dict[str, str],
    save: Callable[[dict[str, str | None]], None],
) -> Seeded:
    """Create the accounts, the case, its team and its recipient, keeping what exists.

    ``save`` receives the passwords after each new account, before anything
    else can fail. A run that stops at a later step leaves every new password
    on file, so the next run can carry them over.
    """
    passwords: dict[str, str | None] = {
        account.username: earlier.get(account.username) for account in ACCOUNTS
    }
    log = []
    for account in ACCOUNTS:
        password = new_password()
        outcome = server.create_user(account, password)
        if outcome.created:
            passwords[account.username] = password
            save(passwords)
            log.append(f"Created account {account.username}.")
        else:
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


def accounts_text(demo: Demo, passwords: dict[str, str | None], *, local: bool = False) -> str:
    """The accounts file: who is who on the demo case, and their passwords."""
    start_over = (
        "docs/demo.md (Without Docker) says how to delete them with the rest of the demo data."
        if local
        else "`docker compose down -v` deletes them with the rest of the demo data."
    )
    lines = [
        "# Demo accounts",
        "",
        f"Test accounts for the pilot demo at {FRONTEND_URL}. Never reuse these passwords, and "
        f"never use these accounts with real evidence. {start_over}",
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


def setup_cases(server: Server, demo: Demo, accounts_file: Path, *, local: bool) -> Seeded:
    """Apply the migrations, then create the accounts, the case and its team.

    The passwords go to ``accounts_file``; none is printed.
    """
    # A failed migration stops the run, whatever its message says.
    server.call("db", "upgrade", keep_existing=False)
    print("Database is up to date.")

    def save(passwords: dict[str, str | None]) -> None:
        write_private(REPO / accounts_file, accounts_text(demo, passwords, local=local))

    seeded = seed(server, demo, known_passwords(REPO / accounts_file), save)
    for line in seeded.log:
        print(line)
    save(seeded.passwords)
    return seeded


# ---------------------------------------------------------------------------
# Step 7: the test images
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DemoImage:
    """An image to register in the demo case, and what the officer records about it."""

    path: Path
    file_name: str
    details: str


def sha256_file(path: Path) -> str:
    """The SHA-256 of a file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        while chunk := reader.read(COPY_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def in_backend_image(root: Path, mounts: Sequence[tuple[str, str]], command: str) -> list[str]:
    """A ``docker run`` of the backend image with folders of ``root`` mounted, offline.

    It runs as root so it can write to the mounts, and on Linux gives what it
    wrote back to this user, who could not delete it otherwise.
    """
    volumes = [part for local, inside in mounts for part in ("-v", f"{root / local}:{inside}")]
    if sys.platform.startswith("linux"):
        command += f" && chown -R {os.getuid()}:{os.getgid()} " + " ".join(
            inside.split(":")[0] for _, inside in mounts if not inside.endswith(":ro")
        )
    return [
        "docker", "run", "--rm", "--network", "none", "--user", "root", *volumes,
        BACKEND_IMAGE, "sh", "-c", command,
    ]  # fmt: skip


def build_in_backend_image(root: Path, run: Runner, command: list[str], what: str) -> None:
    """Run a build in the backend image.

    Raises:
        SetupError: If it fails.
    """
    result = run(command, None)
    if result.returncode != 0:
        raise SetupError(f"Building {what} failed: {output_text(result)[-800:]}")


def synthetic_image(root: Path, run: Runner) -> Path:
    """The synthetic 8 MiB ext4 fixture, built in the backend image if missing."""
    image = root / SYNTHETIC_IMAGE
    if not image.exists():
        command = in_backend_image(
            root, [("fixtures", "/app/fixtures")], "python fixtures/ext4_image.py"
        )
        build_in_backend_image(root, run, command, SYNTHETIC_IMAGE.name)
        print(f"Built {SYNTHETIC_IMAGE.as_posix()}.")
    return image


def try_me_image(root: Path, run: Runner) -> Path:
    """try-me.ext4, the image to upload by hand, built in the backend image if missing."""
    image = root / TRY_ME_IMAGE
    if not image.exists():
        (root / IMAGES_DIR).mkdir(parents=True, exist_ok=True)
        mounts = [("scripts", "/app/scripts:ro"), (IMAGES_DIR.as_posix(), "/out")]
        command = in_backend_image(root, mounts, "python scripts/try_me_image.py /out")
        build_in_backend_image(root, run, command, TRY_ME_IMAGE.name)
        print(f"Built {TRY_ME_IMAGE.as_posix()} and its expected listing.")
    return image


def open_url(url: str) -> BinaryIO:
    """Open a download over HTTPS, naming this script as the client.

    NIST's server refuses Python's default User-Agent with 403, so send a plain
    name for this tool. It carries nothing about the user.
    """
    # Callers pass only the fixed HTTPS URLs defined above.
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    reply: BinaryIO = urllib.request.urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS)  # noqa: S310
    return reply


def download_checked(url: str, target: Path, *, size: int, sha256: str, opener: Opener) -> None:
    """Download ``url`` to ``target`` only if its size and SHA-256 are the ones given.

    The bytes go to a partial file that is renamed only once both match, so a
    failed or tampered download never leaves a file that looks right.

    Raises:
        SetupError: If the download fails or its bytes differ.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".partial")
    digest = hashlib.sha256()
    received = 0
    try:
        with opener(url) as reply, partial.open("wb") as writer:
            # Read one byte past the expected size, so a longer file is caught.
            while chunk := reply.read(min(COPY_CHUNK, size + 1 - received)):
                digest.update(chunk)
                writer.write(chunk)
                received += len(chunk)
                if received > size:
                    break
        if received != size or digest.hexdigest() != sha256:
            raise SetupError(
                f"{url} sent {received} bytes with SHA-256 {digest.hexdigest()}, "
                f"not the {size} bytes with SHA-256 {sha256} recorded for it."
            )
        partial.replace(target)
    except (urllib.error.URLError, OSError) as error:
        raise SetupError(f"Downloading {url} failed: {error}") from error
    finally:
        partial.unlink(missing_ok=True)


def dfr15_partition(root: Path, opener: Opener = open_url) -> Path:
    """The DFR-15 ext4 partition, downloaded from NIST and extracted if missing."""
    target = root / DFR15_PARTITION
    if target.exists():
        return target
    archive = root / DFR15_ARCHIVE
    if not archive.exists() or sha256_file(archive) != DFR15_ARCHIVE_SHA256:
        print(f"Downloading {DFR15_URL} ({DFR15_ARCHIVE_BYTES:,} bytes).")
        download_checked(
            DFR15_URL, archive, size=DFR15_ARCHIVE_BYTES, sha256=DFR15_ARCHIVE_SHA256, opener=opener
        )
    full = target.with_name("dfr-15-ext.full.dd")
    sys.path.insert(0, str(root / "fixtures"))
    try:
        fixture = importlib.import_module("dfr15")
        with bz2.open(archive, "rb") as reader, full.open("wb") as writer:
            shutil.copyfileobj(reader, writer, COPY_CHUNK)
        # Copies the partition out and checks it against its pinned SHA-256.
        fixture.extract(full, target)
    except Exception as error:  # FixtureError, or a broken archive
        raise SetupError(f"Extracting the DFR-15 partition failed: {error}") from error
    finally:
        full.unlink(missing_ok=True)
        sys.path.remove(str(root / "fixtures"))
    print(f"Extracted {DFR15_PARTITION.as_posix()} and checked its SHA-256.")
    return target


def dfr15_image(root: Path, opener: Opener = open_url) -> DemoImage:
    """DFR-15's ext4 partition as a demo image."""
    return DemoImage(
        dfr15_partition(root, opener),
        "dfr-15-ext.dd",
        "NIST CFReDS DFR-15, ext4 partition. Public test image.",
    )


def connect_client(base_url: str) -> Any:
    """The project's own API client, which uploads in resumable chunks (docs/uploads.md).

    Raises:
        SetupError: If eviSeal is not installed in this environment.
    """
    try:
        from eviseal.client.api_client import EvisealClient
    except ImportError as error:
        raise SetupError(
            "Registering the images needs eviSeal installed. Run the script with any "
            f"Python 3.12 or later and it installs eviSeal into {VENV_DIR}, or pass --no-images."
        ) from error
    return EvisealClient(base_url, timeout_seconds=30.0)


def register_images(
    demo: Demo,
    password: str,
    images: Sequence[DemoImage],
    connect: Callable[[str], Any] = connect_client,
) -> list[str]:
    """Upload and register each image the case does not hold yet, as the seizing officer."""
    log = []
    try:
        with connect(API_URL) as client:
            client.login(IMAGE_OFFICER, password)
            stored = {item.sha256: item for item in client.items(demo.case_id)}
            for image in images:
                digest = sha256_file(image.path)
                if digest in stored:
                    item = stored[digest]
                    log.append(f"Kept image {image.file_name}: already {item.item_id}.")
                    continue
                upload_id = client.upload_file(
                    image.path, demo.case_id, file_name=image.file_name, declared_sha256=digest
                )
                intake = client.register_item(demo.case_id, upload_id, image.details)
                coverage = str(getattr(intake.item.coverage, "value", intake.item.coverage))
                paths = intake.certificate.leaf_count
                listed = f", {paths} paths listed" if paths is not None else ""
                log.append(
                    f"Registered {image.file_name} as {intake.item.item_id}: "
                    f"{COVERAGE_WORDS.get(coverage, coverage)}{listed}."
                )
    except SetupError:
        raise
    except Exception as error:  # the client's ApiError, UploadError and the like
        raise SetupError(f"Registering the demo images failed: {error}") from error
    return log


def prepare_images(root: Path, run: Runner, opener: Opener = open_url) -> list[DemoImage]:
    """Build or download the images to register, and build try-me.ext4 to upload by hand."""
    images = [
        DemoImage(
            synthetic_image(root, run),
            "synthetic-8mib.ext4",
            "Synthetic 8 MiB raw ext4 test image built by fixtures/ext4_image.py.",
        ),
        dfr15_image(root, opener),
    ]
    try_me_image(root, run)
    return images


# ---------------------------------------------------------------------------
# Without Docker: keys, settings and the two programs
# ---------------------------------------------------------------------------


def local_key_dir(root: Path) -> Path:
    """Where a local backend's keys go: var/keys, unless this user can't read them."""
    files = [root / KEY_DIR / name for _, name in KEY_SETTINGS]
    if all(not path.exists() or os.access(path, os.R_OK) for path in files):
        return KEY_DIR
    return LOCAL_KEY_DIR


def own_key_settings() -> bool:
    """Whether the key settings are set already, to key files of the user's choosing."""
    return all(os.environ.get(name) for name, _ in KEY_SETTINGS)


@contextlib.contextmanager
def local_settings(key_dir: Path) -> Iterator[None]:
    """Point eviseal-server at the keys in ``key_dir`` for this run.

    Key settings that are set already stay as they are, and every setting is
    restored afterwards.
    """
    saved = {name: os.environ.get(name) for name, _ in KEY_SETTINGS}
    for name, file_name in KEY_SETTINGS:
        os.environ.setdefault(name, (key_dir / file_name).as_posix())
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def port_in_use(port: int) -> bool:
    """Whether something on this computer already listens on ``port``."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


@dataclass
class LocalService:
    """A program this script started, and the file its output goes to."""

    name: str
    process: subprocess.Popen[bytes]
    log: Path
    handle: IO[bytes]

    def tail(self, lines: int = 20) -> str:
        """The last lines of its log."""
        self.handle.flush()
        text = self.log.read_text(encoding="utf-8", errors="replace")
        return "\n".join(text.splitlines()[-lines:])

    def stop(self) -> None:
        """Stop it if it still runs, and close its log."""
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.handle.close()


def start_service(name: str, command: Sequence[str], log: Path) -> LocalService:
    """Start ``command`` from the repository root, its output going to ``log``."""
    log.parent.mkdir(parents=True, exist_ok=True)
    handle = log.open("ab")
    process = subprocess.Popen(  # noqa: S603 - commands are built by this script
        list(command), cwd=REPO, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT
    )
    return LocalService(name, process, log, handle)


def frontend_command() -> list[str]:
    """Streamlit with the web app, on this computer only, without usage statistics."""
    return [
        sys.executable, "-m", "streamlit", "run", FRONTEND_APP,
        "--server.address", "127.0.0.1", "--server.port", str(FRONTEND_PORT),
        "--server.headless", "true", "--browser.gatherUsageStats", "false",
    ]  # fmt: skip


def wait_for_service(service: LocalService, url: str, seconds: int) -> None:
    """Wait until ``service`` answers ``url``.

    Raises:
        SetupError: If it stops, or doesn't answer within ``seconds``.
    """
    deadline = time.monotonic() + seconds
    while not answers(url):
        if service.process.poll() is not None:
            raise SetupError(
                f"The {service.name} stopped while starting. The end of "
                f"{service.log.as_posix()}:\n{service.tail()}"
            )
        if time.monotonic() >= deadline:
            raise SetupError(
                f"The {service.name} did not answer {url} within {seconds} s. "
                f"See {service.log.as_posix()}."
            )
        time.sleep(1)


def watch(services: Sequence[LocalService]) -> int:
    """Keep running until a service stops on its own; return 1 when one does."""
    while True:
        for service in services:
            if service.process.poll() is not None:
                print(
                    f"The {service.name} stopped (exit {service.process.returncode}). The end "
                    f"of {service.log.as_posix()}:\n{service.tail()}",
                    file=sys.stderr,
                )
                return 1
        time.sleep(1)


@contextlib.contextmanager
def stop_on_signals() -> Iterator[None]:
    """Treat SIGTERM, SIGHUP and Windows' Ctrl+Break like Ctrl+C while the demo runs.

    So the backend and the web app stop with this script, instead of running on
    without it. Each signal is handled only where the system has it.
    """
    names = ("SIGTERM", "SIGHUP", "SIGBREAK")
    numbers = [getattr(signal, name) for name in names if hasattr(signal, name)]

    def interrupt(number: int, frame: object) -> None:
        raise KeyboardInterrupt

    previous = {number: signal.signal(number, interrupt) for number in numbers}
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def serve_locally(demo: Demo, passwords: dict[str, str | None], *, images: bool) -> int:
    """Run the backend and the web app on this computer until Ctrl+C.

    Registers DFR-15 in the demo case first, unless ``images`` is False. An
    image that fails is reported and skipped, and the demo keeps running.

    Raises:
        SetupError: If a port is taken or a program doesn't start.
    """
    for port, what in ((BACKEND_PORT, "backend"), (FRONTEND_PORT, "web app")):
        if port_in_use(port):
            raise SetupError(
                f"Port {port}, which the {what} needs, is already in use. Stop the program "
                "using it, or an earlier demo with docker compose down, then run the script again."
            )
    logs = REPO / LOG_DIR
    services: list[LocalService] = []
    with stop_on_signals():
        try:
            services.append(
                start_service("backend", [local_server_command(), "serve"], logs / "backend.log")
            )
            services.append(start_service("web app", frontend_command(), logs / "frontend.log"))
            wait_for_service(services[0], HEALTH_URL, BACKEND_WAIT_SECONDS)
            wait_for_service(services[1], FRONTEND_HEALTH_URL, FRONTEND_WAIT_SECONDS)
            officer = passwords.get(IMAGE_OFFICER)
            if images and officer is not None:
                try:
                    for line in register_images(demo, officer, [dfr15_image(REPO)]):
                        print(line)
                except SetupError as error:
                    print(f"Skipped the image: {error}", file=sys.stderr)
            print(f"\nThe demo is ready. Sign in at {FRONTEND_URL}.")
            print(f"Usernames and passwords are in {LOCAL_ACCOUNTS_FILE.as_posix()}.")
            if shutil.which("fls") is None or shutil.which("debugfs") is None:
                print(
                    "The Sleuth Kit or e2fsprogs isn't on PATH, so ext4 images show as Not indexed "
                    "(docs/demo.md, Without Docker)."
                )
            print(f"It runs until you press Ctrl+C. Logs: {LOG_DIR.as_posix()}.")
            return watch(services)
        except KeyboardInterrupt:
            print("\nStopping the demo.")
            return 0
        finally:
            for service in services:
                service.stop()


# ---------------------------------------------------------------------------
# The whole run
# ---------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """Read the command line."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--case-id", default=Demo.case_id, help="ID of the demo case")
    parser.add_argument("--title", default=Demo.title, help="title of the demo case")
    parser.add_argument(
        "--no-images",
        action="store_true",
        help="skip the test images, and with them the DFR-15 download",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="run the demo without Docker: a local backend and web app, until Ctrl+C",
    )
    parser.add_argument(
        "--no-start",
        action="store_true",
        help="with Docker, use the stack as it runs now; with --local, only set up",
    )
    return parser.parse_args(argv)


def run_local(options: argparse.Namespace, demo: Demo, run: Runner, *, start: bool) -> int:
    """Set up the demo without Docker, then run it unless ``start`` is False."""
    key_dir = KEY_DIR
    if not own_key_settings():
        key_dir = local_key_dir(REPO)
        created = ensure_keys(REPO, run, local_server_command, key_dir=key_dir)
        if created:
            print(f"Created server keys {', '.join(created)} in {key_dir.as_posix()}.")
    with local_settings(key_dir):
        server = Server([local_server_command()], in_container=False, run=run)
        seeded = setup_cases(server, demo, LOCAL_ACCOUNTS_FILE, local=True)
        if not start:
            print(f"\nSet up without starting. Passwords: {LOCAL_ACCOUNTS_FILE.as_posix()}.")
            print("To run the demo, run python scripts/demo_setup.py --local")
            return 0
        return serve_locally(demo, seeded.passwords, images=not options.no_images)


def run_docker(options: argparse.Namespace, demo: Demo, run: Runner, ask: Asker | None) -> int:
    """Set up the demo in Docker, offering the local demo if Docker fails."""
    if ensure_env(REPO):
        print(f"Wrote {ENV_FILE} with a new database password.")
    created_keys = ensure_keys(REPO, run, local_server_command)
    if created_keys:
        print(f"Created server keys {', '.join(created_keys)} in {KEY_DIR.as_posix()}.")
        if sys.platform.startswith("linux"):
            # The container user (UID 10001) cannot read files this user owns
            # with mode 600, and only the operator may give them away.
            raise SetupError(
                "On Linux the container user must own the new keys before the stack "
                "starts. Run this, then run the script again:\n"
                "  sudo chown 10001:10001 var/keys/system.key var/keys/checkpoint.key "
                "var/keys/server-keys.passphrase"
            )
    fixer = DockerFixer()
    try:
        if not options.no_start:
            docker_preflight(fixer)
            start_stack(fixer)
        wait_for_stack()
    except DockerError as problem:
        report_docker_problem(problem, fixer.tried)
        choice = ask_to_run_locally(ask)
        if choice:
            print("\nSetting up the demo without Docker.")
            return run_local(options, demo, run, start=True)
        if choice is None:
            print(
                "To set up the demo without Docker, run: python scripts/demo_setup.py --local",
                file=sys.stderr,
            )
        print(
            "Stopped. Fix the problem above, then run python scripts/demo_setup.py again.",
            file=sys.stderr,
        )
        return 1

    server = Server(IN_CONTAINER, in_container=True, run=run)
    seeded = setup_cases(server, demo, ACCOUNTS_FILE, local=False)
    images = not options.no_images
    if images:
        officer = seeded.passwords.get(IMAGE_OFFICER)
        if officer is None:
            print(f"Skipped the images: the password of {IMAGE_OFFICER} is unknown.")
        else:
            for line in register_images(demo, officer, prepare_images(REPO, run)):
                print(line)
    print(f"\nThe demo is ready. Sign in at {FRONTEND_URL}.")
    print(f"Usernames and passwords are in {ACCOUNTS_FILE.as_posix()}.")
    if images:
        print("To see the files eviSeal listed in each image: python scripts/show_inventory.py")
        print(f"To try an upload yourself, register {TRY_ME_IMAGE.as_posix()} as {IMAGE_OFFICER}.")
    return 0


def main(
    argv: Sequence[str] | None = None, run: Runner = run_command, ask: Asker | None = None
) -> int:
    """Set up the demo; return 0, or 1 with a message if a step failed.

    ``ask`` answers the question whether to go on without Docker; by default
    the user does, when the script runs in a terminal.
    """
    options = parse_args(argv)
    demo = Demo(case_id=options.case_id, title=options.title)
    try:
        if options.local:
            return run_local(options, demo, run, start=not options.no_start)
        return run_docker(options, demo, run, ask)
    except SetupError as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        return 1


def entry(argv: Sequence[str] | None = None) -> int:
    """Run from the command line: find or make a Python that can run the demo, then run it."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args == [CHECK_OPTION]:
        print(",".join(missing_here(REPO)))
        return 0
    try:
        handed_over = bootstrap(args)
        if handed_over is not None:
            return handed_over
        return main(args)
    except SetupError as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(entry())
