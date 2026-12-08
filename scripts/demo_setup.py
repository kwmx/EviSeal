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
7. Two test images, registered in the case by the seizing officer: the
   synthetic 8 MiB ext4 image from fixtures/ext4_image.py, and the ext4
   partition of NIST CFReDS DFR-15, downloaded from NIST and checked against
   its pinned SHA-256 values. It also builds `var/demo/images/try-me.ext4`
   (scripts/try_me_image.py) to upload by hand, without registering it.

The usernames and passwords go to `var/demo/accounts.md`, which Git ignores and
only you can read. They are never printed. A second run keeps the passwords of
accounts it made before, and skips an image the case already holds.
`scripts/show_inventory.py` then prints the files eviSeal listed in each image.

`--no-images` skips step 7, and with it the download. `--local` runs steps 4 to
6 against a backend started outside Docker, on whatever database
`EVISEAL_DATABASE_URL` names, and writes its accounts to
`var/demo/accounts-local.md` instead.

Demo data only. Never use these accounts or this script with real evidence.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/setup.md (a demo in one step), docs/architecture.md (admin commands)
"""

import argparse
import bz2
import hashlib
import importlib
import os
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
from typing import Any, BinaryIO, Final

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
        message = (result.stdout + result.stderr).decode("utf-8", errors="replace").strip()
        raise SetupError(f"Building {what} failed: {message[-800:]}")


def synthetic_image(root: Path, run: Runner) -> Path:
    """The synthetic 8 MiB ext4 fixture, built in the backend image if missing."""
    image = root / SYNTHETIC_IMAGE
    if not image.exists():
        command = in_backend_image(
            root, [("fixtures", "/app/fixtures")], "python fixtures/ext4_image.py"
        )
        build_in_backend_image(root, run, command, SYNTHETIC_IMAGE.name)
        print(f"Built {SYNTHETIC_IMAGE}.")
    return image


def try_me_image(root: Path, run: Runner) -> Path:
    """try-me.ext4, the image to upload by hand, built in the backend image if missing."""
    image = root / TRY_ME_IMAGE
    if not image.exists():
        (root / IMAGES_DIR).mkdir(parents=True, exist_ok=True)
        mounts = [("scripts", "/app/scripts:ro"), (IMAGES_DIR.as_posix(), "/out")]
        command = in_backend_image(root, mounts, "python scripts/try_me_image.py /out")
        build_in_backend_image(root, run, command, TRY_ME_IMAGE.name)
        print(f"Built {TRY_ME_IMAGE} and its expected listing.")
    return image


type Opener = Callable[[str], BinaryIO]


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
    print(f"Extracted {DFR15_PARTITION} and checked its SHA-256.")
    return target


def connect_client(base_url: str) -> Any:
    """The project's own API client, which uploads in resumable chunks (docs/uploads.md).

    Raises:
        SetupError: If eviSeal is not installed in this environment.
    """
    try:
        from eviseal.client.api_client import EvisealClient
    except ImportError as error:
        raise SetupError(
            "Registering the images needs eviSeal installed. Activate the project's "
            "virtual environment (docs/setup.md), or pass --no-images."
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
        DemoImage(
            dfr15_partition(root, opener),
            "dfr-15-ext.dd",
            "NIST CFReDS DFR-15, ext4 partition. Public test image.",
        ),
    ]
    try_me_image(root, run)
    return images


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

        def save(passwords: dict[str, str | None]) -> None:
            write_private(REPO / accounts_file, accounts_text(demo, passwords))

        seeded = seed(server, demo, known_passwords(REPO / accounts_file), save)
        for line in seeded.log:
            print(line)
        write_private(REPO / accounts_file, accounts_text(demo, seeded.passwords))
        images = not (options.local or options.no_images)
        if images:
            officer = seeded.passwords.get(IMAGE_OFFICER)
            if officer is None:
                print(f"Skipped the images: the password of {IMAGE_OFFICER} is unknown.")
            else:
                for line in register_images(demo, officer, prepare_images(REPO, run)):
                    print(line)
    except SetupError as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        return 1

    print(f"\nThe demo is ready. Sign in at {FRONTEND_URL}.")
    print(f"Usernames and passwords are in {accounts_file.as_posix()}.")
    if images:
        print("To see the files eviSeal listed in each image: python scripts/show_inventory.py")
        print(f"To try an upload yourself, register {TRY_ME_IMAGE.as_posix()} as {IMAGE_OFFICER}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
