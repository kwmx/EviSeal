"""Tests for issuing signed case checkpoints.

Owner: Faisal Alhisan (@kwmx)
Design: A4 section 3.2, views 06 and 08
"""

from pathlib import Path

import pytest
from sqlalchemy import select

from eviseal.core import codec, custody
from eviseal.core.clock import FixedClock
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import InvalidRequestError, NotFoundError
from eviseal.core.keys import KeyRole, load_verification_key
from eviseal.core.records import Checkpoint, CustodyAction, CustodyResult
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.custody import CheckpointRecord
from eviseal.server.db.session import Database
from eviseal.server.services import checkpoints, custody_log


def add_entries(database: Database, settings: Settings, case_id: str, count: int) -> None:
    with database.scope() as session:
        for _ in range(count):
            event = CustodyEvent(
                case_id=case_id,
                time="2026-12-12T09:30:00Z",
                actor="officer.one",
                action=CustodyAction.INTAKE,
                result=CustodyResult.SUCCESS,
            )
            custody_log.record(session, settings, event)


def test_checkpoint_vouches_for_the_current_tip(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    case_with_team: str,
    server_key_files: Path,
) -> None:
    add_entries(database, server_settings, case_with_team, 3)
    signed = checkpoints.issue_checkpoint(database, server_settings, fixed_clock, case_with_team)

    with database.scope() as session:
        tip = custody_log.log_tip(session, case_with_team)
        stored = session.scalars(select(CheckpointRecord)).one()
    assert tip is not None
    assert (signed.entry_number, signed.entry_hash) == (3, custody.entry_hash(tip))
    assert (signed.issuer, signed.issue_time) == ("eviseal-central", "2026-12-12T09:30:00Z")
    assert stored.record_json.encode() == codec.canonicalize(signed)

    # A receiver holding only the public checkpoint key can verify it.
    public = load_verification_key(
        server_key_files / "checkpoint.pub.json", frozenset({KeyRole.CHECKPOINT})
    )
    assert codec.verify(signed, public).status is CheckStatus.VERIFIED


def test_empty_log_has_nothing_to_vouch_for(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, case_with_team: str
) -> None:
    with pytest.raises(InvalidRequestError, match="no custody entries"):
        checkpoints.issue_checkpoint(database, server_settings, fixed_clock, case_with_team)


def test_unknown_case_is_not_found(
    database: Database, server_settings: Settings, fixed_clock: FixedClock
) -> None:
    with pytest.raises(NotFoundError):
        checkpoints.issue_checkpoint(database, server_settings, fixed_clock, "case-999")


def test_checkpoint_file_round_trips(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, case_with_team: str
) -> None:
    add_entries(database, server_settings, case_with_team, 1)
    signed = checkpoints.issue_checkpoint(database, server_settings, fixed_clock, case_with_team)
    assert codec.parse_record(codec.canonicalize(signed), Checkpoint) == signed
