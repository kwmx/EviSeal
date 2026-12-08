"""Tests for scripts/demo_setup.py, the one-step pilot demo setup.

No Docker and no backend: a fake runner stands in for eviseal-server and
answers each admin command the way the real one does, including its "already
exists" refusals. The tests check what the script creates, what it keeps on a
second run, and that no password reaches a command line or the terminal.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/setup.md (a demo in one step)
"""

import re
import stat
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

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
    seeded = seed(Server(["eviseal-server"], in_container=False, run=runner), Demo(), {})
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
    seeded = seed(server, Demo(), {"admin": "earlier-admin-pass", "leader.one": "earlier-leader"})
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


def test_a_local_run_writes_the_accounts_file_and_prints_no_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.setattr(demo_setup, "local_server_command", lambda: "eviseal-server")
    runner = FakeRunner()
    assert demo_setup.main(["--local", "--case-id", "case-demo-009"], run=runner) == 0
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


def test_a_failed_step_reports_it_and_returns_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.setattr(demo_setup, "local_server_command", lambda: "eviseal-server")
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
    monkeypatch.setattr(demo_setup, "start_stack", lambda: started.append("up"))
    monkeypatch.setattr(demo_setup, "wait_for_backend", lambda: started.append("waited"))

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
    assert started == ["up", "waited"]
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
    assert started == ["waited"]


def test_on_linux_new_keys_stop_the_run_until_the_container_user_owns_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    runner, started = docker_run(tmp_path, monkeypatch, "linux")
    assert demo_setup.main([], run=runner) == 1
    assert "sudo chown 10001:10001" in capsys.readouterr().err
    assert started == []
    # The keys exist now, so the next run goes on to start the stack.
    assert demo_setup.main([], run=runner) == 0
    assert started == ["up", "waited"]


def test_a_failed_migration_stops_the_run_even_if_it_says_already(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(demo_setup, "REPO", tmp_path)
    monkeypatch.setattr(demo_setup, "local_server_command", lambda: "eviseal-server")
    runner = FakeRunner(lambda _: (1, 'Error: relation "users" already exists.'))
    assert demo_setup.main(["--local"], run=runner) == 1
    assert "db upgrade failed" in capsys.readouterr().err
    assert len(runner.calls) == 1
