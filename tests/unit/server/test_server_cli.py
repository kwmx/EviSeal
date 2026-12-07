"""Tests for the eviseal-server admin commands.

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from eviseal.core import codec
from eviseal.core.clock import SystemClock
from eviseal.core.custody import CustodyEvent
from eviseal.core.records import Checkpoint, CustodyAction, CustodyResult
from eviseal.server.cli import main
from eviseal.server.config import get_settings
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.custody import CheckpointRecord
from eviseal.server.db.session import Database, create_db_engine
from eviseal.server.services import custody_log, identity
from support.accounts import TEST_PASSWORD
from support.database import mysql_database_defaults


def test_keys_generate_creates_server_key_pair(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    passphrase = tmp_path / "passphrase"
    passphrase.write_text("server cli test passphrase\n")
    args = ["keys", "generate", "--role", "checkpoint", "--key-id", "checkpoint-2026"]
    args += ["--out", str(tmp_path / "cp.key"), "--public-out", str(tmp_path / "cp.pub.json")]
    args += ["--passphrase-file", str(passphrase)]
    assert main(args) == 0
    assert "checkpoint key checkpoint-2026" in capsys.readouterr().out

    # Running it again must not replace the existing key.
    assert main(args) == 1
    assert "never overwritten" in capsys.readouterr().err


def test_keys_generate_refuses_receiver_role(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(
            [
                "keys",
                "generate",
                "--role",
                "receiver",
                "--key-id",
                "r",
                "--out",
                "a",
                "--public-out",
                "b",
            ]
        )


def test_db_upgrade_needs_alembic_ini(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["db", "upgrade"]) == 2
    assert "alembic.ini" in capsys.readouterr().err


def table_names() -> set[str]:
    """Return the tables in the configured database."""
    engine = create_db_engine(get_settings())
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_db_upgrade_runs_on_an_empty_database(
    server_env: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    assert main(["db", "upgrade"]) == 0
    assert {"alembic_version", "users", "cases", "custody_entries"} <= table_names()


def test_migrations_downgrade_to_empty_and_upgrade_again(
    server_env: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every migration's downgrade must run on every database, so a bad upgrade
    # can be rolled back. Only Alembic's own bookkeeping table may remain.
    monkeypatch.chdir(repo_root)
    config = Config(str(repo_root / "alembic.ini"))
    assert main(["db", "upgrade"]) == 0
    command.downgrade(config, "base")
    assert table_names() <= {"alembic_version"}
    command.upgrade(config, "head")
    command.check(config)


@pytest.mark.database  # Runs in the PostgreSQL and MySQL jobs with the other migration tests.
def test_migrations_have_a_single_head(repo_root: Path) -> None:
    # Two branches that each add a migration create two heads. Merge them with
    # "alembic merge heads" before merging the second pull request.
    scripts = ScriptDirectory.from_config(Config(str(repo_root / "alembic.ini")))
    assert len(scripts.get_heads()) <= 1


def test_migrations_match_models(
    server_env: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A model change without a migration (or the reverse) fails here.
    monkeypatch.chdir(repo_root)
    assert main(["db", "upgrade"]) == 0
    command.check(Config(str(repo_root / "alembic.ini")))


def test_db_upgrade_refuses_a_mysql_database_that_is_not_utf8mb4(
    server_env: Path,
    mysql_database_url: str,
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(repo_root)
    with mysql_database_defaults(mysql_database_url, "CHARACTER SET latin1"):
        assert main(["db", "upgrade"]) == 1
    assert "needs utf8mb4" in capsys.readouterr().err


@pytest.mark.parametrize("collation", ["utf8mb4_unicode_ci", "utf8mb4_0900_bin"])
def test_migrations_work_under_another_mysql_default_collation(
    server_env: Path,
    mysql_database_url: str,
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    collation: str,
) -> None:
    # Plain text columns take the database's collation, which is not drift.
    monkeypatch.chdir(repo_root)
    config = Config(str(repo_root / "alembic.ini"))
    with mysql_database_defaults(mysql_database_url, f"COLLATE {collation}"):
        command.upgrade(config, "head")
        command.check(config)
        command.downgrade(config, "base")
        assert table_names() <= {"alembic_version"}


def insert_rows_the_mysql_downgrade_cannot_keep(problem: str) -> None:
    """Store either two case IDs that differ only in case, or a record longer than TEXT."""
    now = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    database = Database.from_settings(get_settings())
    try:
        with database.scope() as session:
            session.add(Case(case_id="case-001", title="Lower", created_at=now))
            if problem == "case":
                session.add(Case(case_id="CASE-001", title="Upper", created_at=now))
                return
            session.flush()
            session.add(
                CheckpointRecord(
                    case_id="case-001",
                    entry_number=1,
                    entry_hash="0" * 64,
                    issued_at=now,
                    record_json='{"padding":"' + "x" * 70_000 + '"}',
                )
            )
    finally:
        database.dispose()


@pytest.mark.parametrize(
    ("problem", "message"),
    [("case", "differ only in case"), ("length", "more than TEXT's")],
)
def test_mysql_downgrade_refuses_before_changing_anything(
    server_env: Path,
    mysql_database_url: str,
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
    message: str,
) -> None:
    # MySQL cannot roll DDL back, so a half-done downgrade would leave the
    # columns and alembic_version disagreeing.
    monkeypatch.chdir(repo_root)
    config = Config(str(repo_root / "alembic.ini"))
    assert main(["db", "upgrade"]) == 0
    insert_rows_the_mysql_downgrade_cannot_keep(problem)
    # Later migrations step down first. Stop there, so only the portable types
    # migration (6b0e312b9694) is left to refuse.
    command.downgrade(config, "6b0e312b9694")
    with pytest.raises(RuntimeError, match=message):
        command.downgrade(config, "4c06d6b7298c")
    # Nothing changed: upgrading again reaches head with every column as the
    # models describe.
    command.upgrade(config, "head")
    command.check(config)


@pytest.fixture
def migrated(server_env: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An upgraded throwaway database, with a fast password cost, ready for admin commands."""
    monkeypatch.setenv("EVISEAL_PASSWORD_HASH_COST", "10")
    get_settings.cache_clear()
    monkeypatch.chdir(repo_root)
    assert main(["db", "upgrade"]) == 0
    return server_env


def test_admin_commands_set_up_users_and_a_case(
    migrated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    password_file = migrated / "password"
    password_file.write_text(TEST_PASSWORD + "\n")
    create = ["users", "create", "--display-name", "Leader One", "--password-file"]
    assert main([*create, str(password_file), "--username", "leader.one"]) == 0
    assert main(["cases", "create", "--case-id", "case-001", "--title", "Pilot case"]) == 0
    assign = ["--case-id", "case-001", "--username", "leader.one", "--role", "leader"]
    assert main(["cases", "assign", *assign]) == 0
    output = capsys.readouterr().out
    assert "Created user leader.one." in output
    assert "leader.one is now leader on case case-001." in output

    # The account works: the password from the file signs in.
    settings = get_settings()
    database = Database.from_settings(settings)
    try:
        issued = identity.authenticate(
            database, settings, SystemClock(), "leader.one", TEST_PASSWORD
        )
    finally:
        database.dispose()
    assert issued.user.display_name == "Leader One"

    assert main(["cases", "unassign", *assign]) == 0
    assert main(["cases", "unassign", *assign]) == 1
    assert "is not leader" in capsys.readouterr().err


def test_admin_commands_report_rule_breaks(
    migrated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    short = migrated / "short"
    short.write_text("too short\n")
    args = ["users", "create", "--username", "u1", "--display-name", "U", "--password-file"]
    assert main([*args, str(short)]) == 1
    assert "12 to 256" in capsys.readouterr().err


def test_admin_cannot_be_assigned_as_case_role(migrated: Path) -> None:
    with pytest.raises(SystemExit):
        main(["cases", "assign", "--case-id", "c", "--username", "u", "--role", "admin"])


def test_checkpoints_issue_writes_a_signed_file(
    migrated: Path,
    server_key_files: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for role in ("system", "checkpoint"):
        monkeypatch.setenv(
            f"EVISEAL_{role.upper()}_KEY_FILE", str(server_key_files / f"{role}.key")
        )
    monkeypatch.setenv("EVISEAL_KEY_PASSPHRASE_FILE", str(server_key_files / "passphrase"))
    get_settings.cache_clear()
    assert main(["cases", "create", "--case-id", "case-001", "--title", "Pilot case"]) == 0

    settings = get_settings()
    database = Database.from_settings(settings)
    try:
        with database.scope() as session:
            event = CustodyEvent(
                case_id="case-001",
                time="2026-12-12T09:30:00Z",
                actor="officer.one",
                action=CustodyAction.INTAKE,
                result=CustodyResult.SUCCESS,
            )
            custody_log.record(session, settings, event)
    finally:
        database.dispose()

    out = migrated / "case-001.checkpoint.json"
    assert main(["checkpoints", "issue", "--case-id", "case-001", "--out", str(out)]) == 0
    signed = codec.parse_record(out.read_bytes(), Checkpoint)
    assert (signed.case_id, signed.entry_number) == ("case-001", 1)
    assert "at entry 1" in capsys.readouterr().out

    # The file is never replaced.
    assert main(["checkpoints", "issue", "--case-id", "case-001", "--out", str(out)]) == 1
    assert "never overwritten" in capsys.readouterr().err


def test_uploads_cleanup_reports_how_many_were_removed(
    migrated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["uploads", "cleanup"]) == 0
    assert "Removed 0 expired upload session(s)." in capsys.readouterr().out


def test_an_administrator_names_a_recipient(
    migrated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["cases", "create", "--case-id", "case-001", "--title", "Pilot case"]) == 0
    add = ["recipients", "add", "--case-id", "case-001", "--name", "Receiving team"]
    assert main([*add, "--recipient-id", "receiving-team", "--full-log"]) == 0
    assert main([*add, "--recipient-id", "summary-team"]) == 0
    output = capsys.readouterr().out
    assert "Named recipient receiving-team for case case-001, with the full log." in output
    assert "Named recipient summary-team for case case-001, without the full log." in output
    # Naming the same recipient twice is refused.
    assert main([*add, "--recipient-id", "receiving-team"]) == 1
