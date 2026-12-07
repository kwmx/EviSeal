"""Evidence items and their versions, as intake registers them.

An item belongs to one case, and its ID is unique within that case. Intake
generates item IDs in lowercase only, so two IDs never differ only in case: a
receiver rejects ZIP member names that do, and the package builder refuses to
export them (docs/security.md, ZIP handling). Each stored file is one item
version. Intake creates version 1 in the pilot; later versions
wait for Semester 2.

The version columns use the IntakeCertificate field names
(eviseal.core.records), so the table and the signed record say the same thing
in the same words. ``certificate_json`` holds the exact canonical bytes of the
signed certificate and is the authoritative copy, as ``record_json`` is for the
custody log. Release and export read the certificate back with
eviseal.core.codec.parse_record. The other columns repeat its fields so the
server can list and search items without parsing every certificate.

Approvals, releases and exports name one item version with a composite foreign
key to ``item_versions.(case_id, item_id, version)``.

The inventories table holds the signed file list of an indexed image version
(task ADL-3), one row per version at most. Intake writes it in the same unit
of work as the version, whose certificate binds the same root.

``file_name`` and ``acquisition_details`` come from the uploader. They are
claims, never part of a storage path. eviSeal records the acquisition details
but does not check them, and they are not in the signed certificate (A4
section 3.2). Intake caps them at 4 KiB before writing.

Sizes and leaf counts are BigInteger because images can pass the 2 GiB limit of
a 32-bit column. IDs and hashes use ``id_string`` and the signed certificate
uses ``long_text`` (eviseal.server.db.base), so the tables behave the same on
SQLite, PostgreSQL and MySQL. ``storage_ref`` holds up to 512 characters: a path
built from two 128-character IDs and a version runs past 255.

Owner: Adel Alrashdi (@adel14saad), tasks ADL-2 and ADL-3
Design: A4 sections 3.2 and 3.4, docs/records.md (intake certificate and inventory)
"""

from datetime import datetime

from sqlalchemy import BigInteger, ForeignKey, ForeignKeyConstraint, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string, long_text


class EvidenceItem(Base):
    """One piece of evidence in a case. Its stored files are its versions."""

    __tablename__ = "items"

    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), primary_key=True)
    item_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class EvidenceItemVersion(Base):
    """One stored file of an item, with the values its intake certificate signs."""

    __tablename__ = "item_versions"
    __table_args__ = (
        ForeignKeyConstraint(["case_id", "item_id"], ["items.case_id", "items.item_id"]),
    )

    case_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    item_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)

    # Signed in the intake certificate. certificate_json stays authoritative.
    file_name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(id_string(64))
    officer: Mapped[str] = mapped_column(ForeignKey("users.username"))
    intake_time: Mapped[datetime] = mapped_column(UtcDateTime)
    # A value of eviseal.core.records.Coverage: opaque, complete or incomplete.
    coverage: Mapped[str] = mapped_column(String(16))
    # Set only for an indexed image. Its signed file list is in ItemInventory.
    profile: Mapped[str | None] = mapped_column(String(128))
    leaf_count: Mapped[int | None] = mapped_column(BigInteger)
    merkle_root: Mapped[str | None] = mapped_column(id_string(64))
    certificate_json: Mapped[str] = mapped_column(long_text())

    # Not signed. Where the store keeps the file, relative to its root, for
    # people and audits; the store finds the file from the IDs.
    storage_ref: Mapped[str] = mapped_column(id_string(512))
    # The officer's statement about how the evidence was acquired. A claim only.
    acquisition_details: Mapped[str | None] = mapped_column(Text)
    # The upload the bytes came from, kept for the audit trail.
    upload_id: Mapped[str | None] = mapped_column(ForeignKey("upload_sessions.upload_id"))


class ItemInventory(Base):
    """The signed inventory of one image version, as indexing built it.

    ``inventory_json`` holds the exact canonical bytes of the signed Inventory
    record and is the authoritative copy; export reads it back with
    eviseal.core.codec.parse_record. The other columns repeat its fields, plus
    the coverage that the record itself does not carry, so the server can
    list them without parsing each inventory.
    """

    __tablename__ = "inventories"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
        ),
    )

    case_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    item_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)

    # A value of eviseal.core.records.Coverage: complete or incomplete. An
    # opaque item has no inventory.
    coverage: Mapped[str] = mapped_column(String(16))
    profile: Mapped[str] = mapped_column(String(128))
    leaf_count: Mapped[int] = mapped_column(BigInteger)
    merkle_root: Mapped[str] = mapped_column(id_string(64))
    indexed_at: Mapped[datetime] = mapped_column(UtcDateTime)
    inventory_json: Mapped[str] = mapped_column(long_text())
