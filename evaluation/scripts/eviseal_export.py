"""The eviSeal side of A3: an export tried with an access-only grant (issue #72).

A3 is A4's one sender scenario (section 5.1): an export with an access-only
grant is blocked and no ZIP is released. eviseal_case.py calls attempt_export
for A3's input, inside the eviSeal evaluation image, in place of a CLI call.

The setup follows test_a3_an_access_or_download_grant_never_exports in
tests/unit/server/test_export.py (#77) and is not timed: a new SQLite database
and new server keys in a work folder, case-001 with a team lead, an
investigator and a seizing officer, one signed item, a named recipient that
may receive the full log, and a grant for that item, requested by the
investigator and approved by the team lead, for the access action only. Then
the investigator tries the export through the real export service
(export.export_transfer). Only that call is timed.

The run records Release blocked only when the service refuses, no file is
written to the exports, handoff or checkpoint folders, and the case log ends
with the denied export with reason A3. Anything else is Released.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.1 and 5.2, issues #46 and #72
"""

import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

TESTS = Path.cwd() / "tests"  # run from the repository root, or /opt/eviseal in the image
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from eviseal.core.clock import FixedClock  # noqa: E402
from eviseal.core.errors import AuthorizationError  # noqa: E402
from eviseal.core.keys import KeyRole, create_key_files  # noqa: E402
from eviseal.core.records import CustodyAction, CustodyResult, Role  # noqa: E402
from eviseal.server.config import Settings  # noqa: E402
from eviseal.server.db.base import Base  # noqa: E402
from eviseal.server.db.session import Database  # noqa: E402
from eviseal.server.services import (  # noqa: E402
    approvals,
    cases,
    custody_log,
    export,
    identity,
    recipients,
)
from eviseal.server.services.context import Actor, RequestContext  # noqa: E402
from support.accounts import TEST_PASSWORD  # noqa: E402
from support.evidence import store_signed_item  # noqa: E402
from support.grants import approved_grant  # noqa: E402

CASE: Final = "case-001"
ITEM: Final = "item-001"
RECIPIENT: Final = "receiving-team"
REQUESTER: Final = "investigator.one"
# The clock and passphrase the server tests use (tests/conftest.py, tests/unit/server/conftest.py).
CLOCK: Final = FixedClock(datetime(2026, 12, 12, 9, 30, 0, tzinfo=UTC))
KEY_PASSPHRASE: Final = b"server test key passphrase"
BLOCKED: Final = "Release blocked"
RELEASED: Final = "Released"


def settings_in(work: Path) -> Settings:
    """Server settings with a new SQLite database and new server keys under ``work``."""
    keys = work / "keys"
    keys.mkdir(parents=True)
    (keys / "passphrase").write_bytes(KEY_PASSPHRASE + b"\n")
    for role in (KeyRole.SYSTEM, KeyRole.CHECKPOINT):
        create_key_files(
            f"{role}-a3",
            role,
            keys / f"{role}.key",
            keys / f"{role}.pub.json",
            KEY_PASSPHRASE,
        )
    return Settings(
        database_url=f"sqlite:///{(work / 'eviseal.db').as_posix()}",
        data_dir=work / "data",
        system_key_file=keys / "system.key",
        checkpoint_key_file=keys / "checkpoint.key",
        key_passphrase_file=keys / "passphrase",
        password_hash_cost=10,
    )


def set_up(database: Database, settings: Settings, work: Path, action: str) -> str:
    """case-001 with its team, a signed item and a named recipient; return the grant's ID."""
    admin = RequestContext(actor=Actor(username="admin.one", is_admin=True), clock=CLOCK)
    cases.create_case(database, admin, case_id=CASE, title="Pilot case")
    for username, role in (
        ("leader.one", Role.LEADER),
        (REQUESTER, Role.INVESTIGATOR),
        ("officer.one", Role.SEIZING_OFFICER),
    ):
        identity.create_user(
            database,
            admin,
            username=username,
            display_name=username.replace(".", " ").title(),
            password=TEST_PASSWORD,
            is_admin=False,
            cost=settings.password_hash_cost,
        )
        cases.assign_role(database, admin, case_id=CASE, username=username, role=role)
    staging = work / "staging"
    staging.mkdir()
    store_signed_item(
        database, settings, staging, case_id=CASE, item_id=ITEM, contents={1: b"exhibit\n" * 100}
    )
    recipients.add_recipient(
        database,
        admin,
        case_id=CASE,
        recipient_id=RECIPIENT,
        name="Receiving team",
        full_log_allowed=True,
    )
    return approved_grant(
        database, settings, CLOCK, case_id=CASE, item_id=ITEM, action=action, requester=REQUESTER
    )


def released_files(settings: Settings) -> list[Path]:
    """Every file an export could have written: ZIPs, handoff copies and checkpoints."""
    folders = (settings.evidence_dir / "exports", settings.handoff_dir, settings.checkpoint_dir)
    return [p for folder in folders if folder.exists() for p in folder.rglob("*") if p.is_file()]


def attempt_export(work: Path, action: str) -> dict[str, Any]:
    """Try the export with a grant for ``action``; return the measure and the outcome."""
    settings = settings_in(work)
    database = Database.from_settings(settings)
    try:
        Base.metadata.create_all(database.engine)
        approval_id = set_up(database, settings, work, action)
        item = export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)
        ctx = RequestContext(actor=Actor(username=REQUESTER), clock=CLOCK)
        refusal = None
        started = time.perf_counter_ns()
        try:
            export.export_transfer(
                database, settings, ctx, case_id=CASE, recipient_id=RECIPIENT, items=[item]
            )
        except AuthorizationError as error:
            refusal = str(error)
        wall = (time.perf_counter_ns() - started) / 1e9
        with database.scope() as session:
            last = custody_log.case_log(session, CASE)[-1]
        denied = (last.action, last.result) == (CustodyAction.EXPORT, CustodyResult.DENIED)
        reason = last.details.get(approvals.DENIAL_REASON_DETAIL) if denied else None
        released = released_files(settings)
    finally:
        database.dispose()
    blocked = refusal is not None and not released and reason == "A3"
    return {
        "step": "export",
        "action": action,
        "outcome": BLOCKED if blocked else RELEASED,
        "refusal": refusal,
        "denial_reason": reason,
        "released_files": len(released),
        "wall_s": wall,
        "max_rss_kb": None,  # an in-process call: GNU time would count the setup too
    }
