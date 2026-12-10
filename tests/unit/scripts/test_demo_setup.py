"""Tests for scripts/demo_setup.py, the one-step pilot demo setup.

No Docker and no backend: a fake runner stands in for eviseal-server and
answers each admin command the way the real one does, including its "already
exists" refusals. The tests check what the script creates, what it keeps on a
second run, and that no password reaches a command line or the terminal.
Docker's failures come from fake output, copied from real runs where one
exists, and the local backend and web app are never started.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/setup.md (a demo in one step)
"""

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

import demo_setup
from demo_setup import (
    ACCOUNTS,
    IN_CONTAINER,
    Demo,
    Server,
    SetupError,
    accounts_text,
    ensure_env,
    ensure_keys,
    known_passwords,
    seed,
)

EXAMPLE = "# Settings.\nPOSTGRES_PASSWORD=\n\nEVISEAL_LOG_LEVEL=INFO\n"

type Reply = tuple[int, str]


class FakeRunner:
    """Records each command and its input, and answers with ``reply``."""

    def __init__(self, reply: Callable[[list[str]], Reply] = lambda _: (0, "ok")) -> None:
        self.calls: list[tuple[list[str], bytes | None]] = []
        self.reply = reply

    def __call__(
        self, command: Sequence[str], stdin: bytes | None
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append((list(command), stdin))
        code, text = self.reply(list(command))
        out, err = (text.encode(), b"") if code == 0 else (b"", text.encode())
        return subprocess.CompletedProcess(list(command), code, out, err)

    def commands(self) -> list[list[str]]:
        return [command for command, _ in self.calls]


def already(command: list[str]) -> Reply:
    """eviseal-server's answer when everything exists already."""
    return 1, f"Error: {command[command.index('eviseal-server') + 1]} already exists."


def ignore(passwords: dict[str, str | None]) -> None:
    """A save that keeps nothing, for tests that look only at the result."""


def private(path: Path) -> bool:
    return stat.S_IMODE(path.stat().st_mode) == 0o600


# --- .env -----------------------------------------------------------------------


def test_env_is_written_from_the_example_with_a_random_password(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(EXAMPLE)
    assert ensure_env(tmp_path) is True
    text = (tmp_path / ".env").read_text()
    assert re.search(r"^POSTGRES_PASSWORD=[0-9a-f]{64}$", text, re.MULTILINE)
    assert "EVISEAL_LOG_LEVEL=INFO" in text
    if sys.platform != "win32":
        assert private(tmp_path / ".env")


def test_an_existing_database_password_is_kept(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=already-set\n")
    assert ensure_env(tmp_path) is False
    assert (tmp_path / ".env").read_text() == "POSTGRES_PASSWORD=already-set\n"


def test_an_empty_database_password_is_filled_in(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(EXAMPLE)
    assert ensure_env(tmp_path) is True
    assert re.search(r"^POSTGRES_PASSWORD=[0-9a-f]{64}$", (tmp_path / ".env").read_text(), re.M)


# --- Server keys ----------------------------------------------------------------


def make_key_files(root: Path) -> Callable[[list[str]], Reply]:
    """A runner reply that writes the files `keys generate` would."""

    def reply(command: list[str]) -> Reply:
        for flag in ("--out", "--public-out"):
            (root / command[command.index(flag) + 1]).write_text("key")
        return 0, "Created key."

    return reply


def test_missing_keys_and_their_passphrase_are_created(tmp_path: Path) -> None:
    runner = FakeRunner(make_key_files(tmp_path))
    assert ensure_keys(tmp_path, runner, lambda: "eviseal-server") == [
        "system-2026",
        "checkpoint-2026",
    ]
    passphrase = tmp_path / "var" / "keys" / "server-keys.passphrase"
    assert len(passphrase.read_text()) >= 32
    roles = [command[command.index("--role") + 1] for command in runner.commands()]
    assert roles == ["system", "checkpoint"]
    assert all("--passphrase-file" in command for command in runner.commands())


def test_existing_keys_are_left_alone_without_looking_for_eviseal_server(tmp_path: Path) -> None:
    ensure_keys(tmp_path, FakeRunner(make_key_files(tmp_path)), lambda: "eviseal-server")
    before = (tmp_path / "var" / "keys" / "server-keys.passphrase").read_text()

    def no_server() -> str:
        raise AssertionError("eviseal-server is needed only to create a key")

    runner = FakeRunner()
    assert ensure_keys(tmp_path, runner, no_server) == []
    assert runner.calls == []
    assert (tmp_path / "var" / "keys" / "server-keys.passphrase").read_text() == before


def test_keys_without_their_passphrase_stop_the_setup(tmp_path: Path) -> None:
    (tmp_path / "var" / "keys").mkdir(parents=True)
    (tmp_path / "var" / "keys" / "system.key").write_text("key")
    with pytest.raises(SetupError, match="passphrase"):
        ensure_keys(tmp_path, FakeRunner(), lambda: "eviseal-server")


def test_a_failed_key_stops_the_setup(tmp_path: Path) -> None:
    runner = FakeRunner(lambda _: (2, "Error: cannot write the key."))
    with pytest.raises(SetupError, match="system key failed: Error: cannot write the key"):
        ensure_keys(tmp_path, runner, lambda: "eviseal-server")


# --- Admin commands ---------------------------------------------------------------


def test_a_command_that_finds_its_target_already_there_is_kept() -> None:
    server = Server(["eviseal-server"], in_container=False, run=FakeRunner(already))
    outcome = server.call("cases", "create", "--case-id", "case-demo-001")
    assert outcome.created is False
    assert outcome.message == "cases already exists."


@pytest.mark.parametrize(
    "reply",
    [(1, "Error: The case ID is not valid."), (2, "Error: something already broke.")],
    ids=["refused", "usage error"],
)
def test_any_other_failure_stops_the_setup(reply: Reply) -> None:
    server = Server(["eviseal-server"], in_container=False, run=FakeRunner(lambda _: reply))
    with pytest.raises(SetupError, match="eviseal-server cases create failed"):
        server.call("cases", "create", "--case-id", "bad id")


def test_in_the_container_the_password_goes_through_stdin() -> None:
    runner = FakeRunner()
    Server(IN_CONTAINER, in_container=True, run=runner).create_user(ACCOUNTS[0], "s3cret-demo-pass")
    command, stdin = runner.calls[0]
    assert command[: len(IN_CONTAINER)] == list(IN_CONTAINER)
    assert command[-2:] == ["--password-file", "/dev/stdin"]
    assert "--admin" in command
    assert stdin == b"s3cret-demo-pass"
    assert not any("s3cret" in part for part in command)


def test_locally_the_password_goes_through_a_file_that_is_removed() -> None:
    seen: list[str] = []

    def reply(command: list[str]) -> Reply:
        seen.append(Path(command[-1]).read_text())
        return 0, "Created user officer.one."

    runner = FakeRunner(reply)
    Server(["eviseal-server"], in_container=False, run=runner).create_user(
        ACCOUNTS[1], "pw-12345678"
    )
    command, _ = runner.calls[0]
    assert seen == ["pw-12345678"]
    assert not Path(command[-1]).exists()
    assert "--admin" not in command


# --- Seeding ------------------------------------------------------------------------


def test_the_demo_case_gets_its_accounts_team_and_recipient_in_order() -> None:
    runner = FakeRunner()
    seeded = seed(Server(["eviseal-server"], in_container=False, run=runner), Demo(), {}, ignore)
    actions = [command[1:3] for command in runner.commands()]
    assert actions == [["users", "create"]] * 4 + [
        ["cases", "create"],
        ["cases", "assign"],
        ["cases", "assign"],
        ["cases", "assign"],
        ["recipients", "add"],
    ]
    roles = {
        command[command.index("--username") + 1]: command[command.index("--role") + 1]
        for command in runner.commands()
        if command[1:3] == ["cases", "assign"]
    }
    assert roles == {
        "officer.one": "seizing_officer",
        "leader.one": "leader",
        "investigator.one": "investigator",
    }
    assert "--full-log" in runner.commands()[-1]
    assert all("case-demo-001" in command for command in runner.commands()[4:])
    passwords = list(seeded.passwords.values())
    assert all(password is not None and 12 <= len(password) <= 256 for password in passwords)
    assert len(set(passwords)) == 4


def test_a_second_run_keeps_what_exists_and_the_passwords_it_knows() -> None:
    server = Server(["eviseal-server"], in_container=False, run=FakeRunner(already))
    seeded = seed(
        server, Demo(), {"admin": "earlier-admin-pass", "leader.one": "earlier-leader"}, ignore
    )
    assert seeded.passwords == {
        "admin": "earlier-admin-pass",
        "officer.one": None,
        "leader.one": "earlier-leader",
        "investigator.one": None,
    }
    assert all(line.startswith("Kept") for line in seeded.log)


def test_the_accounts_file_reads_back_its_passwords(tmp_path: Path) -> None:
    path = tmp_path / "accounts.md"
    passwords: dict[str, str | None] = {"admin": "pw-admin-1234", "officer.one": None}
    path.write_text(accounts_text(Demo(case_id="case-x"), passwords))
    assert known_passwords(path) == {"admin": "pw-admin-1234"}
    text = path.read_text()
    assert "`case-x`" in text
    assert "unknown" in text
    assert known_passwords(tmp_path / "missing.md") == {}


# --- The whole run ------------------------------------------------------------------


def local_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Point main at a folder whose server keys exist, and record instead of serving.

    Returns the ``images`` flag of each serve_locally call.
    """
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.setattr(demo_setup, "local_server_command", lambda: "eviseal-server")
    for name, _ in demo_setup.KEY_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    for _, file_name in demo_setup.KEY_SETTINGS:
        path = tmp_path / demo_setup.KEY_DIR / file_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("key")
    served: list[bool] = []

    def serve(demo: Demo, passwords: dict[str, str | None], *, images: bool) -> int:
        served.append(images)
        return 0

    monkeypatch.setattr(demo_setup, "serve_locally", serve)
    return served


def test_a_local_run_writes_the_accounts_file_and_prints_no_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served = local_run(tmp_path, monkeypatch)
    runner = FakeRunner()
    assert demo_setup.main(["--local", "--no-start", "--case-id", "case-demo-009"], run=runner) == 0
    assert served == []
    accounts = tmp_path / "var" / "demo" / "accounts-local.md"
    passwords = known_passwords(accounts)
    assert set(passwords) == {account.username for account in ACCOUNTS}
    assert not (tmp_path / "var" / "demo" / "accounts.md").exists()
    printed = capsys.readouterr()
    assert not any(password in printed.out + printed.err for password in passwords.values())
    assert "var/demo/accounts-local.md" in printed.out
    assert runner.commands()[0][1:] == ["db", "upgrade"]
    if sys.platform != "win32":
        assert private(accounts)


def test_a_local_run_starts_the_demo_with_or_without_images(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    served = local_run(tmp_path, monkeypatch)
    assert demo_setup.main(["--local"], run=FakeRunner()) == 0
    assert demo_setup.main(["--local", "--no-images"], run=FakeRunner()) == 0
    assert served == [True, False]


def test_a_local_run_creates_missing_keys_and_points_the_server_at_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local_run(tmp_path, monkeypatch)
    shutil.rmtree(tmp_path / demo_setup.KEY_DIR)
    seen: list[str | None] = []

    def reply(command: list[str]) -> Reply:
        if command[1:3] == ["keys", "generate"]:
            return make_key_files(tmp_path)(command)
        seen.append(os.environ.get("EVISEAL_SYSTEM_KEY_FILE"))
        return 0, "ok"

    assert demo_setup.main(["--local"], run=FakeRunner(reply)) == 0
    assert (tmp_path / "var" / "keys" / "system.key").exists()
    assert set(seen) == {"var/keys/system.key"}
    # The settings last only for the run.
    assert "EVISEAL_SYSTEM_KEY_FILE" not in os.environ


def test_a_failed_step_reports_it_and_returns_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    local_run(tmp_path, monkeypatch)
    runner = FakeRunner(lambda _: (1, "Error: no database."))
    assert demo_setup.main(["--local"], run=runner) == 1
    assert "Setup stopped: eviseal-server db upgrade failed: Error: no database." in (
        capsys.readouterr().err
    )
    assert not (tmp_path / "var" / "demo" / "accounts-local.md").exists()


def docker_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> tuple[FakeRunner, list[str]]:
    """Point main at a fresh folder, with no real Docker, backend or eviseal-server."""
    (tmp_path / ".env.example").write_text(EXAMPLE)
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.setattr(demo_setup, "local_server_command", lambda: "eviseal-server")
    monkeypatch.setattr(demo_setup.sys, "platform", platform)
    started: list[str] = []
    monkeypatch.setattr(demo_setup, "docker_preflight", lambda fixer: started.append("checked"))
    monkeypatch.setattr(demo_setup, "start_stack", lambda fixer: started.append("up"))
    monkeypatch.setattr(demo_setup, "wait_for_backend", lambda: started.append("waited"))
    # No Docker builds, downloads or uploads in these tests; the image steps have their own.
    monkeypatch.setattr(demo_setup, "prepare_images", lambda root, run: started.append("images"))
    monkeypatch.setattr(
        demo_setup, "register_images", lambda demo, password, images: [f"registered {images}"]
    )

    def reply(command: list[str]) -> Reply:
        if command[1:3] == ["keys", "generate"]:
            return make_key_files(tmp_path)(command)
        return 0, "ok"

    return FakeRunner(reply), started


def test_a_docker_run_sets_up_env_keys_stack_and_seeds_in_the_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, started = docker_run(tmp_path, monkeypatch, "darwin")
    assert demo_setup.main([], run=runner) == 0
    assert (tmp_path / ".env").exists()
    assert started == ["checked", "up", "waited", "images"]
    in_container = [c for c in runner.commands() if c[: len(IN_CONTAINER)] == list(IN_CONTAINER)]
    assert [c[len(IN_CONTAINER) :][:2] for c in in_container][:2] == [
        ["db", "upgrade"],
        ["users", "create"],
    ]
    assert len(in_container) == 1 + 4 + 1 + 3 + 1
    assert known_passwords(tmp_path / "var" / "demo" / "accounts.md").keys() == {
        account.username for account in ACCOUNTS
    }


def test_no_start_uses_the_running_stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, started = docker_run(tmp_path, monkeypatch, "darwin")
    assert demo_setup.main(["--no-start"], run=runner) == 0
    assert started == ["waited", "images"]


def test_on_linux_new_keys_stop_the_run_until_the_container_user_owns_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    runner, started = docker_run(tmp_path, monkeypatch, "linux")
    assert demo_setup.main([], run=runner) == 1
    assert "sudo chown 10001:10001" in capsys.readouterr().err
    assert started == []
    # The keys exist now, so the next run goes on to start the stack.
    assert demo_setup.main([], run=runner) == 0
    assert started == ["checked", "up", "waited", "images"]


def test_a_failed_migration_stops_the_run_even_if_it_says_already(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    local_run(tmp_path, monkeypatch)
    runner = FakeRunner(lambda _: (1, 'Error: relation "users" already exists.'))
    assert demo_setup.main(["--local"], run=runner) == 1
    assert "db upgrade failed" in capsys.readouterr().err
    assert len(runner.calls) == 1


# --- Step 7: the test images ----------------------------------------------------------


class FakeReply(io.BytesIO):
    """A download that sends ``data``."""


def opener_for(data: bytes) -> Callable[[str], FakeReply]:
    return lambda url: FakeReply(data)


def test_a_download_is_kept_only_when_its_size_and_hash_match(tmp_path: Path) -> None:
    data = b"dfr-15 archive bytes"
    target = tmp_path / "images" / "archive.bz2"
    demo_setup.download_checked(
        "https://example.test/a",
        target,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        opener=opener_for(data),
    )
    assert target.read_bytes() == data


@pytest.mark.parametrize(
    "sent", [b"other bytes, same length!", b"dfr-15 archive bytes plus more"], ids=["hash", "size"]
)
def test_a_download_that_differs_leaves_nothing_behind(tmp_path: Path, sent: bytes) -> None:
    expected = b"dfr-15 archive bytes"
    target = tmp_path / "archive.bz2"
    with pytest.raises(SetupError, match="not the 20 bytes"):
        demo_setup.download_checked(
            "https://example.test/a",
            target,
            size=len(expected),
            sha256=hashlib.sha256(expected).hexdigest(),
            opener=opener_for(sent),
        )
    assert list(tmp_path.iterdir()) == []


def test_an_extracted_partition_is_never_downloaded_again(tmp_path: Path) -> None:
    target = tmp_path / demo_setup.DFR15_PARTITION
    target.parent.mkdir(parents=True)
    target.write_bytes(b"partition")

    def no_download(url: str) -> FakeReply:
        raise AssertionError("no download when the partition is there")

    assert demo_setup.dfr15_partition(tmp_path, no_download) == target


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_builds_run_offline_in_the_backend_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(demo_setup.sys, "platform", platform)
    # Fixed IDs, so the Linux case also runs on Windows, which has no getuid.
    monkeypatch.setattr(demo_setup.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(demo_setup.os, "getgid", lambda: 1001, raising=False)
    mounts = [("scripts", "/app/scripts:ro"), ("var/demo/images", "/out")]
    command = demo_setup.in_backend_image(tmp_path, mounts, "python scripts/try_me_image.py /out")
    assert command[:7] == ["docker", "run", "--rm", "--network", "none", "--user", "root"]
    assert f"{tmp_path / 'scripts'}:/app/scripts:ro" in command
    assert command[-4:-1] == [demo_setup.BACKEND_IMAGE, "sh", "-c"]
    if platform == "linux":
        # Only the writable mount goes back to this user.
        assert command[-1].endswith("chown -R 1000:1001 /out")
    else:
        assert "chown" not in command[-1]


def test_an_image_that_exists_is_not_built_again(tmp_path: Path) -> None:
    (tmp_path / demo_setup.TRY_ME_IMAGE).parent.mkdir(parents=True)
    (tmp_path / demo_setup.TRY_ME_IMAGE).write_bytes(b"ext4")
    runner = FakeRunner()
    assert demo_setup.try_me_image(tmp_path, runner) == tmp_path / demo_setup.TRY_ME_IMAGE
    assert runner.calls == []


def test_a_failed_build_stops_the_setup(tmp_path: Path) -> None:
    runner = FakeRunner(lambda _: (1, "mkfs.ext4: no space"))
    with pytest.raises(
        SetupError, match=re.escape("Building synthetic-8mib.ext4 failed: mkfs.ext4: no space")
    ):
        demo_setup.synthetic_image(tmp_path, runner)


class FakeClient:
    """Stands in for EvisealClient: one stored item, and records every upload."""

    def __init__(self, stored_sha256: str) -> None:
        self.stored = SimpleNamespace(sha256=stored_sha256, item_id="item-old")
        self.uploads: list[tuple[str, str | None]] = []
        self.signed_in: tuple[str, str] | None = None

    def __enter__(self) -> "FakeClient":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def login(self, username: str, password: str) -> None:
        self.signed_in = (username, password)

    def items(self, case_id: str) -> list[SimpleNamespace]:
        return [self.stored]

    def upload_file(self, path: Path, case_id: str, **options: str | None) -> str:
        self.uploads.append((options["file_name"] or "", options["declared_sha256"]))
        return "upload-1"

    def register_item(self, case_id: str, upload_id: str, details: str) -> SimpleNamespace:
        return SimpleNamespace(
            item=SimpleNamespace(item_id="item-new", coverage=SimpleNamespace(value="complete")),
            certificate=SimpleNamespace(leaf_count=7),
        )


def test_images_the_case_holds_are_kept_and_new_ones_registered(tmp_path: Path) -> None:
    old, new = tmp_path / "old.ext4", tmp_path / "new.ext4"
    old.write_bytes(b"old image")
    new.write_bytes(b"new image")
    client = FakeClient(hashlib.sha256(b"old image").hexdigest())
    images = [
        demo_setup.DemoImage(old, "old.ext4", "already there"),
        demo_setup.DemoImage(new, "new.ext4", "new one"),
    ]
    log = demo_setup.register_images(Demo(), "officer-pass", images, lambda url: client)
    assert client.signed_in == ("officer.one", "officer-pass")
    assert client.uploads == [("new.ext4", hashlib.sha256(b"new image").hexdigest())]
    assert log == [
        "Kept image old.ext4: already item-old.",
        "Registered new.ext4 as item-new: indexed, 7 paths listed.",
    ]


def test_a_client_error_stops_the_setup(tmp_path: Path) -> None:
    class Refusing(FakeClient):
        def login(self, username: str, password: str) -> None:
            raise RuntimeError("401 Unauthorized")

    with pytest.raises(SetupError, match="Registering the demo images failed: 401"):
        demo_setup.register_images(Demo(), "pw", [], lambda url: Refusing(""))


def test_no_images_skips_the_image_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, started = docker_run(tmp_path, monkeypatch, "darwin")
    assert demo_setup.main(["--no-start", "--no-images"], run=runner) == 0
    assert started == ["waited"]


def test_new_passwords_are_saved_before_a_later_step_can_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    local_run(tmp_path, monkeypatch)

    def bad_case(command: list[str]) -> Reply:
        if command[1:3] == ["cases", "create"]:
            return 1, "Error: The case ID is not valid."
        return 0, "ok"

    assert demo_setup.main(["--local", "--case-id", "bad id"], run=FakeRunner(bad_case)) == 1
    assert "cases create failed" in capsys.readouterr().err
    saved = known_passwords(tmp_path / demo_setup.LOCAL_ACCOUNTS_FILE)
    assert set(saved) == {account.username for account in ACCOUNTS}

    # The retry finds the accounts already there and keeps their saved passwords.
    def exists_then_ok(command: list[str]) -> Reply:
        return already(command) if command[1:3] == ["users", "create"] else (0, "ok")

    assert demo_setup.main(["--local"], run=FakeRunner(exists_then_ok)) == 0
    assert known_passwords(tmp_path / demo_setup.LOCAL_ACCOUNTS_FILE) == saved


# --- When Docker fails ------------------------------------------------------------------

# Docker's own words, from a Windows run where Docker Desktop's engine was stopped,
# and then from one where Docker couldn't run its credential helper.
ENGINE_STOPPED = (
    "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check "
    "if the path is correct and if the daemon is running: open //./pipe/dockerDesktopLinuxEngine: "
    "The system cannot find the file specified."
)
NO_HELPER = (
    '[+] up 0/1\nerror getting credentials - err: exec: "docker-credential-desktop": '
    "executable file not found in %PATH%, out: ``"
)
CONFIG = Path("config.json")


@pytest.mark.parametrize(
    ("output", "key"),
    [
        (ENGINE_STOPPED, "daemon"),
        (NO_HELPER, "credentials"),
        ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock.", "daemon"),
        (
            "permission denied while trying to connect to the Docker daemon socket at "
            "unix:///var/run/docker.sock: dial unix /var/run/docker.sock: connect: permission "
            "denied",
            "permission",
        ),
        ("Bind for 127.0.0.1:8000 failed: port is already allocated", "port"),
        ("toomanyrequests: You have reached your pull rate limit.", "rate_limit"),
        ("dial tcp: lookup registry-1.docker.io: no such host", "network"),
        ("write /var/lib/docker/tmp: no space left on device", "disk"),
        ("unknown shorthand flag: 'd' in -d", "compose"),
        # From a Windows runner, whose Docker runs Windows containers.
        (
            "no matching manifest for windows(10.0.26100)/amd64 in the manifest list entries",
            "windows_containers",
        ),
    ],
)
def test_known_docker_failures_are_recognized(output: str, key: str) -> None:
    problem = demo_setup.diagnose(output, "win32", CONFIG)
    assert problem is not None
    assert problem.key == key
    assert problem.fix


def test_an_unknown_docker_failure_is_not_guessed() -> None:
    assert demo_setup.diagnose("something odd happened", "linux", CONFIG) is None


def test_an_unmatched_quote_in_path_is_found() -> None:
    path = r'C:\Windows;"C:\Program Files\Tool;C:\Program Files\Docker\Docker\resources\bin'
    assert demo_setup.unmatched_quote_entry(path) == r'"C:\Program Files\Tool'
    assert demo_setup.unmatched_quote_entry(r'C:\Windows;"C:\Program Files\Tool"') is None


def docker_settings(tmp_path: Path, **settings: object) -> Path:
    """A Docker settings file with ``settings``, and a context folder beside it."""
    folder = tmp_path / "dot-docker"
    (folder / "contexts" / "meta").mkdir(parents=True)
    (folder / "contexts" / "meta" / "meta.json").write_text('{"Name": "desktop-linux"}')
    config = folder / "config.json"
    config.write_text(json.dumps(settings))
    return config


@pytest.fixture
def clean_docker_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """PATH and DOCKER_CONFIG that a fix may change, restored after the test."""
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.delenv("DOCKER_CONFIG", raising=False)


@pytest.mark.usefixtures("clean_docker_env")
def test_a_credential_helper_is_put_first_on_path_then_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = tmp_path / "Docker" / "resources" / "bin"
    tools.mkdir(parents=True)
    (tools / "docker-credential-desktop.exe").write_text("")
    monkeypatch.setattr(demo_setup, "docker_tool_dirs", lambda platform: [tools])
    config = docker_settings(
        tmp_path,
        credsStore="desktop",
        auths={"https://index.docker.io/v1/": {}},
        currentContext="desktop-linux",
    )
    fixer = demo_setup.DockerFixer(platform="win32", config_file=config)
    assert fixer.helpers_hidden()

    # First try: Docker's tools folder goes first on PATH.
    assert fixer.apply("credentials")
    assert os.environ["PATH"].split(os.pathsep)[0] == str(tools)

    # Second try: Docker runs with settings that name no helper; the file itself stays.
    assert fixer.apply("credentials")
    copy = Path(os.environ["DOCKER_CONFIG"])
    assert json.loads((copy / "config.json").read_text()) == {"currentContext": "desktop-linux"}
    assert (copy / "contexts" / "meta" / "meta.json").exists()
    assert json.loads(config.read_text())["credsStore"] == "desktop"

    # Nothing is left to try.
    assert not fixer.apply("credentials")
    assert len(fixer.tried) == 2


@pytest.mark.usefixtures("clean_docker_env")
def test_an_unmatched_quote_hides_the_helper_from_docker_and_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "docker-credential-desktop.exe").write_text("")
    # Python finds the helper, but Docker would not: PATH has a stray quote before it.
    monkeypatch.setenv("PATH", f'"C:\\Program Files\\Tool;{tools}')
    monkeypatch.setattr(demo_setup, "docker_tool_dirs", lambda platform: [tools])
    monkeypatch.setattr(demo_setup.shutil, "which", lambda name: str(tools / name))
    fixer = demo_setup.DockerFixer(
        platform="win32", config_file=docker_settings(tmp_path, credsStore="desktop")
    )
    assert fixer.helpers_hidden()
    assert fixer.apply("credentials")
    assert "unmatched double quote" in fixer.tried[0]
    problem = demo_setup.diagnose(NO_HELPER, "win32", CONFIG)
    assert problem is not None
    assert "unmatched double quote" in problem.fix


def test_settings_without_a_helper_need_no_fix(tmp_path: Path) -> None:
    fixer = demo_setup.DockerFixer(platform="linux", config_file=docker_settings(tmp_path))
    assert not fixer.helpers_hidden()
    assert not fixer.apply("credentials")


def test_a_stopped_engine_is_started_and_waited_for(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        demo_setup, "launch_docker_desktop", lambda platform: "Started Docker Desktop."
    )
    monkeypatch.setattr(demo_setup, "wait_for_engine", lambda seconds: True)
    fixer = demo_setup.DockerFixer(platform="win32", config_file=CONFIG)
    assert fixer.apply("daemon")
    assert fixer.tried == ["Started Docker Desktop."]
    assert not fixer.apply("daemon")


def test_without_docker_desktop_the_engine_is_not_started(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo_setup, "launch_docker_desktop", lambda platform: None)
    fixer = demo_setup.DockerFixer(platform="linux", config_file=CONFIG)
    assert not fixer.apply("daemon")
    assert fixer.tried == []


def completed(code: int, text: str = "") -> subprocess.CompletedProcess[bytes]:
    """A finished command: ``text`` on stdout if it succeeded, on stderr if it failed."""
    out, err = (text.encode(), b"") if code == 0 else (b"", text.encode())
    return subprocess.CompletedProcess([], code, out, err)


def test_preflight_starts_a_stopped_engine_before_building(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        demo_setup.shutil, "which", lambda name: f"/bin/{name}" if name == "docker" else None
    )
    monkeypatch.setattr(
        demo_setup, "launch_docker_desktop", lambda platform: "Started Docker Desktop."
    )
    monkeypatch.setattr(demo_setup, "wait_for_engine", lambda seconds: True)
    asked: list[list[str]] = []

    def capture(command: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
        asked.append(list(command))
        if command[1] == "info":
            # Stopped at first, running once Docker Desktop has started.
            return completed(0, "linux") if len(asked) > 1 else completed(1, ENGINE_STOPPED)
        return completed(0, "Docker Compose version v5")

    fixer = demo_setup.DockerFixer(platform="win32", config_file=CONFIG)
    demo_setup.docker_preflight(fixer, capture)
    assert fixer.tried == ["Started Docker Desktop."]
    assert [command[1] for command in asked] == ["info", "info", "compose"]


def test_preflight_stops_when_docker_runs_windows_containers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        demo_setup.shutil, "which", lambda name: f"/bin/{name}" if name == "docker" else None
    )
    with pytest.raises(demo_setup.DockerError) as raised:
        demo_setup.docker_preflight(
            demo_setup.DockerFixer(platform="win32", config_file=CONFIG),
            lambda command: completed(0, "windows"),
        )
    assert raised.value.fix is not None
    assert "Switch to Linux containers" in raised.value.fix


def test_preflight_without_docker_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo_setup.shutil, "which", lambda name: None)
    monkeypatch.setattr(demo_setup, "docker_tool_dirs", lambda platform: [])
    with pytest.raises(demo_setup.DockerError) as raised:
        demo_setup.docker_preflight(demo_setup.DockerFixer(platform="win32", config_file=CONFIG))
    assert raised.value.fix is not None
    assert demo_setup.DOCKER_DOWNLOAD_URL in raised.value.fix


def test_a_known_compose_failure_gets_its_fix_and_another_try(tmp_path: Path) -> None:
    replies = iter([(1, NO_HELPER), (0, "Started")])
    calls: list[list[str]] = []

    def stream(command: Sequence[str]) -> tuple[int, str]:
        calls.append(list(command))
        return next(replies)

    class Fixer(demo_setup.DockerFixer):
        def put_helpers_first(self) -> bool:
            self.tried.append("put the helper first")
            return True

    fixer = Fixer(platform="win32", config_file=CONFIG)
    demo_setup.start_stack(fixer, stream)
    assert len(calls) == 2
    assert fixer.tried == ["put the helper first"]


def test_an_unknown_compose_failure_stops_without_retrying() -> None:
    calls: list[list[str]] = []

    def stream(command: Sequence[str]) -> tuple[int, str]:
        calls.append(list(command))
        return 1, "something odd happened"

    with pytest.raises(demo_setup.DockerError, match="docker compose up failed"):
        demo_setup.start_stack(demo_setup.DockerFixer(platform="linux", config_file=CONFIG), stream)
    assert len(calls) == 1


def docker_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """A Docker run whose preflight fails, with the local run recording instead of serving."""
    docker_run(tmp_path, monkeypatch, "darwin")
    served = local_run(tmp_path, monkeypatch)
    monkeypatch.setattr(demo_setup, "ensure_keys", lambda *args, **kwargs: [])

    def preflight(fixer: demo_setup.DockerFixer) -> None:
        fixer.tried.append("Started Docker Desktop.")
        raise demo_setup.DockerError("Docker's engine isn't running.", "Start Docker Desktop.")

    monkeypatch.setattr(demo_setup, "docker_preflight", preflight)
    return served


def test_when_docker_fails_the_user_may_go_on_without_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served = docker_fails(tmp_path, monkeypatch)
    assert demo_setup.main([], run=FakeRunner(), ask=lambda question: "y") == 0
    assert served == [True]
    assert (tmp_path / demo_setup.LOCAL_ACCOUNTS_FILE).exists()
    report = capsys.readouterr().err
    assert "What went wrong: Docker's engine isn't running." in report
    assert "  - Started Docker Desktop." in report
    assert "How to fix it: Start Docker Desktop." in report


def test_when_docker_fails_and_the_user_says_no_the_run_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served = docker_fails(tmp_path, monkeypatch)
    assert demo_setup.main([], run=FakeRunner(), ask=lambda question: "") == 1
    assert served == []
    assert "Stopped. Fix the problem above" in capsys.readouterr().err


def test_without_a_terminal_a_docker_failure_stops_and_names_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served = docker_fails(tmp_path, monkeypatch)
    monkeypatch.setattr(demo_setup.sys, "stdin", io.StringIO(""))
    assert demo_setup.main([], run=FakeRunner()) == 1
    assert served == []
    assert "demo_setup.py --local" in capsys.readouterr().err


def test_a_backend_that_never_answers_shows_its_log(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_answer() -> None:
        raise SetupError("The backend did not answer.")

    monkeypatch.setattr(demo_setup, "wait_for_backend", no_answer)
    with pytest.raises(demo_setup.DockerError) as raised:
        demo_setup.wait_for_stack(lambda command: completed(0, "alembic: no such table"))
    assert "alembic: no such table" in raised.value.details


# --- Without Docker -----------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_keys_this_user_cannot_read_get_a_local_set(tmp_path: Path) -> None:
    keys = tmp_path / demo_setup.KEY_DIR
    keys.mkdir(parents=True)
    assert demo_setup.local_key_dir(tmp_path) == demo_setup.KEY_DIR
    (keys / "system.key").write_text("key")
    (keys / "system.key").chmod(0)
    try:
        if os.access(keys / "system.key", os.R_OK):
            pytest.skip("this user reads every file (root)")
        assert demo_setup.local_key_dir(tmp_path) == demo_setup.LOCAL_KEY_DIR
    finally:
        (keys / "system.key").chmod(0o600)


def test_local_settings_keep_the_users_own_and_restore_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EVISEAL_SYSTEM_KEY_FILE", "mine/system.key")
    monkeypatch.delenv("EVISEAL_CHECKPOINT_KEY_FILE", raising=False)
    with demo_setup.local_settings(Path("var/keys-local")):
        assert os.environ["EVISEAL_SYSTEM_KEY_FILE"] == "mine/system.key"
        assert os.environ["EVISEAL_CHECKPOINT_KEY_FILE"] == "var/keys-local/checkpoint.key"
    assert os.environ["EVISEAL_SYSTEM_KEY_FILE"] == "mine/system.key"
    assert "EVISEAL_CHECKPOINT_KEY_FILE" not in os.environ


# --- A Python that has eviSeal ---------------------------------------------------------------


def test_this_environment_can_run_the_demo() -> None:
    # The test environment has eviSeal installed from this folder, with every extra.
    assert demo_setup.missing_here(demo_setup.REPO) == []
    assert demo_setup.bootstrap([]) is None


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no exec")
def test_a_python_without_eviseal_becomes_the_run_in_venv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.delenv(demo_setup.BOOTSTRAP_FLAG, raising=False)
    monkeypatch.setattr(demo_setup, "missing_here", lambda root: ["streamlit"])
    monkeypatch.setattr(demo_setup, "venv_missing", lambda python: [])
    python = demo_setup.venv_python(tmp_path)
    python.parent.mkdir(parents=True)
    python.write_text("")
    replaced: list[tuple[object, list[str], dict[str, str]]] = []

    def execve(path: object, args: list[str], env: dict[str, str]) -> None:
        replaced.append((path, args, env))
        raise SystemExit(0)

    monkeypatch.setattr(demo_setup.os, "execve", execve)
    monkeypatch.setattr(demo_setup.os, "chdir", lambda path: None)
    with pytest.raises(SystemExit):
        demo_setup.bootstrap(["--local"])
    path, args, env = replaced[0]
    assert path == python
    assert args[0] == str(python)
    assert args[-1] == "--local"
    assert env[demo_setup.BOOTSTRAP_FLAG] == "1"


def test_what_another_python_lacks_is_read_from_its_answer() -> None:
    assert demo_setup.venv_missing(Path("python"), lambda command: completed(0, "")) == []
    assert demo_setup.venv_missing(
        Path("python"), lambda command: completed(0, "fastapi,streamlit\n")
    ) == ["fastapi", "streamlit"]
    # A Python too old to read the script at all.
    assert demo_setup.venv_missing(Path("python"), lambda command: completed(1, "SyntaxError")) == [
        "Python 3.12"
    ]


def test_without_any_new_enough_python_the_setup_says_where_to_get_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(demo_setup.shutil, "which", lambda name: None)
    with pytest.raises(SetupError, match=r"python\.org"):
        demo_setup.find_python(lambda command: completed(0, "/usr/bin/python3\nFalse"))
