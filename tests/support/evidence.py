"""Store evidence items with signed intake certificates for server tests.

Intake (ADL-2 part 2) is not built yet, so release and export tests store
originals through the evidence store and write the item rows themselves, with
a certificate signed by the server's system key, as intake will.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: docs/testing.md (shared helpers)
"""

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from eviseal.core import codec
from eviseal.core.clock import format_timestamp
from eviseal.core.keys import KeyRole
from eviseal.core.records import Coverage, IntakeCertificate
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import open_evidence_store

INTAKE_TIME = datetime(2026, 12, 6, 9, 30, tzinfo=UTC)


def store_signed_item(
    database: Database,
    settings: Settings,
    staging: Path,
    *,
    case_id: str,
    item_id: str,
    contents: Mapping[int, bytes],
    officer: str = "officer.one",
) -> None:
    """Store each version in ``contents`` as a read-only original with a signed certificate."""
    store = open_evidence_store(settings)
    key = server_key(settings, KeyRole.SYSTEM)
    with database.scope() as session:
        session.add(EvidenceItem(case_id=case_id, item_id=item_id, created_at=INTAKE_TIME))
        session.flush()
        for version, content in contents.items():
            staged = staging / f"staged-{case_id}-{item_id}-{version}"
            staged.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            stored = store.store_original(
                staged, case_id, item_id, version, size=len(content), sha256=digest
            )
            certificate = codec.sign(
                IntakeCertificate(
                    case_id=case_id,
                    item_id=item_id,
                    version=version,
                    file_name="disk.img",
                    size=len(content),
                    sha256=digest,
                    intake_time=format_timestamp(INTAKE_TIME),
                    officer=officer,
                    coverage=Coverage.OPAQUE,
                    profile=None,
                    leaf_count=None,
                    merkle_root=None,
                    signer_key_id=key.key_id,
                ),
                key,
            )
            session.add(
                EvidenceItemVersion(
                    case_id=case_id,
                    item_id=item_id,
                    version=version,
                    file_name="disk.img",
                    size=len(content),
                    sha256=digest,
                    officer=officer,
                    intake_time=INTAKE_TIME,
                    coverage=Coverage.OPAQUE.value,
                    certificate_json=codec.canonicalize(certificate).decode(),
                    storage_ref=stored.storage_ref,
                )
            )
