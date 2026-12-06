"""Tests for the evidence item and item version tables.

Owner: Adel Alrashdi (@adel14saad), task ADL-2
Design: A4 section 3.2, docs/records.md (intake certificate and inventory)
"""

from datetime import datetime

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from eviseal.core.records import IntakeCertificate
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.services import cases
from eviseal.server.services.context import RequestContext

CASE = "case-001"
ITEM = "item-001"
DIGEST = "ab" * 32
SIGNED_RECORD_FIELDS = {"record_type", "schema_version", "signer_key_id", "signature"}


def _version(**changes: object) -> EvidenceItemVersion:
    values: dict[str, object] = {
        "case_id": CASE,
        "item_id": ITEM,
        "version": 1,
        "file_name": "disk image.dd",
        "size": 5 * 1024**3,  # past the 32-bit limit
        "sha256": DIGEST,
        "officer": "officer.one",
        "intake_time": datetime.fromisoformat("2026-12-06T09:30:00+00:00"),
        "coverage": "opaque",
        "profile": None,
        "leaf_count": None,
        "merkle_root": None,
        "certificate_json": '{"type":"intake_certificate"}',
        "storage_ref": f"originals/{CASE}/{ITEM}-v1",
        "acquisition_details": None,
        "upload_id": None,
    }
    values.update(changes)
    return EvidenceItemVersion(**values)


def _item(item_id: str = ITEM, case_id: str = CASE) -> EvidenceItem:
    return EvidenceItem(
        case_id=case_id,
        item_id=item_id,
        created_at=datetime.fromisoformat("2026-12-06T09:30:00+00:00"),
    )


def test_version_columns_use_the_certificate_field_names() -> None:
    # The table and the signed record must say the same thing in the same words.
    certificate_fields = set(IntakeCertificate.model_fields) - SIGNED_RECORD_FIELDS
    columns = {column.key for column in inspect(EvidenceItemVersion).columns}

    assert certificate_fields <= columns


def test_an_item_version_round_trips(database: Database, case_with_team: str) -> None:
    with database.scope() as session:
        session.add(_item())
        session.flush()
        session.add(
            _version(
                coverage="complete",
                profile="raw-ext4-1",
                leaf_count=2**40,
                merkle_root="cd" * 32,
                acquisition_details="Imaged with a write blocker.",
            )
        )

    with database.scope() as session:
        stored = session.get(EvidenceItemVersion, (CASE, ITEM, 1))
        assert stored is not None
        assert stored.size == 5 * 1024**3
        assert stored.leaf_count == 2**40
        assert stored.intake_time.isoformat() == "2026-12-06T09:30:00+00:00"
        assert stored.acquisition_details == "Imaged with a write blocker."


def test_item_ids_are_unique_per_case_only(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    cases.create_case(database, admin_ctx, case_id="case-002", title="Second case")
    with database.scope() as session:
        session.add_all([_item(), _item(case_id="case-002")])

    with pytest.raises(IntegrityError), database.scope() as session:
        session.add(_item())


def test_a_version_number_is_stored_once(database: Database, case_with_team: str) -> None:
    with database.scope() as session:
        session.add(_item())
        session.flush()
        session.add(_version())

    with pytest.raises(IntegrityError), database.scope() as session:
        session.add(_version(sha256="ef" * 32))


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"item_id": "item-404"}, id="unknown item"),
        pytest.param({"officer": "nobody"}, id="unknown officer"),
        pytest.param({"upload_id": "u" * 32}, id="unknown upload"),
    ],
)
def test_a_version_must_name_existing_rows(
    database: Database, case_with_team: str, changes: dict[str, object]
) -> None:
    with database.scope() as session:
        session.add(_item())

    with pytest.raises(IntegrityError), database.scope() as session:
        session.add(_version(**changes))


def test_an_item_needs_an_existing_case(database: Database) -> None:
    with pytest.raises(IntegrityError), database.scope() as session:
        session.add(_item(case_id="case-404"))
