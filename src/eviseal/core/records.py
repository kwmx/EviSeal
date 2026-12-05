"""Record formats for schema eviseal-0.1 (draft until the 6 December freeze).

These models are the shared contract between the central server and the
companion CLI. They follow the class diagrams in A4 views 02 and 03 and the
field lists in A4 Appendix A. docs/records.md explains every field and lists the
open points to settle before the freeze (task FAI-1).

Rules every model here follows:
    Models check shape, not meaning. A model rejects a malformed digest, a float
    or an unknown field, but it accepts a manifest whose member_count is wrong or
    an approval where the approver is also the requester. Those are verification
    outcomes (Reject with a reason), so the check functions must see them. If a
    model refused them, a tampered ZIP would surface as a parse error instead of
    a reasoned decision.

    No floats anywhere. Integers stay within +/-(2**53 - 1). Strings are strict,
    so a number never slips into a text field.

    Optional fields are always present in the JSON, as null when empty. Every
    record of one type therefore has the same set of keys.

    JSON names come from the field aliases ("type", "schema"), which keeps the
    Python attribute names clear of built-in names. Input is accepted under the
    JSON names only, so a ZIP cannot supply "record_type" in place of "type".

Build records only through these models. Never write signed JSON by hand.
Parse JSON from outside (a ZIP, a checkpoint file) only with
eviseal.core.codec.parse_record, which also rejects duplicate keys.

Owner: Faisal Alhisan (@kwmx)
Design: A4 views 02 and 03, A4 Appendix A, docs/records.md
"""

from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    Strict,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from eviseal.core.constants import MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, SCHEMA_VERSION
from eviseal.core.results import CheckResult, Decision

# Patterns spell out [0-9] because the validator's \d also matches non-ASCII
# digits, such as Arabic-Indic numerals, which would give a second spelling of
# the same value and so different canonical bytes.

# Names Windows reserves for devices. A file named "CON" or "nul.json" cannot be
# created there, and IDs end up in file names on the Windows pilot host.
_WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
)


def _reject_device_name(value: str) -> str:
    """Refuse an ID whose first part is a Windows device name, such as CON or lpt1.txt."""
    if value.split(".", 1)[0].upper() in _WINDOWS_DEVICE_NAMES:
        raise ValueError("IDs cannot be Windows device names such as CON or NUL.")
    return value


# ---------------------------------------------------------------------------
# Field types
# ---------------------------------------------------------------------------

Sha256Hex = Annotated[str, Strict(), StringConstraints(pattern=r"^[0-9a-f]{64}$")]
"""A SHA-256 digest as 64 lowercase hex characters."""

SignatureHex = Annotated[str, Strict(), StringConstraints(pattern=r"^[0-9a-f]{128}$")]
"""An Ed25519 signature (64 bytes) as 128 lowercase hex characters."""

Identifier = Annotated[
    str,
    Strict(),
    StringConstraints(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$",
    ),
    AfterValidator(_reject_device_name),
]
"""An ID or account name: ASCII letters, digits, '.', '_' and '-', starting and
ending with a letter or digit. Safe to use as a file name on Windows and Linux."""

_IDENTIFIER_ADAPTER: TypeAdapter[str] = TypeAdapter(Identifier)

# The identifier rule in words, for error messages wherever an ID is refused.
IDENTIFIER_RULE: Final = (
    "letters, digits, '.', '_' and '-', starting and ending with a letter or digit"
)


def is_identifier(value: object) -> bool:
    """Say whether ``value`` is a valid Identifier.

    Code outside the models (key IDs, usernames, case IDs from admin commands)
    checks IDs with this one function, so every ID follows the same rule.
    """
    try:
        _IDENTIFIER_ADAPTER.validate_python(value)
    except ValidationError:
        return False
    return True


UtcTimestamp = Annotated[
    str,
    Strict(),
    StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"),
]
"""UTC time with whole seconds, as written by eviseal.core.clock.format_timestamp."""

SafeInt = Annotated[int, Strict(), Field(ge=MIN_SAFE_INTEGER, le=MAX_SAFE_INTEGER)]
"""Any integer that JSON parsers on both ends represent exactly."""

ByteCount = Annotated[int, Strict(), Field(ge=0, le=MAX_SAFE_INTEGER)]
"""A size, length or count. Never negative."""

ItemVersion = Annotated[int, Strict(), Field(ge=1, le=MAX_SAFE_INTEGER)]
"""An evidence item version. Versions start at 1."""

EntryNumber = Annotated[int, Strict(), Field(ge=1, le=MAX_SAFE_INTEGER)]
"""A custody log sequence number. The first entry is 1."""

RecordPath = Annotated[str, Strict(), StringConstraints(min_length=1, max_length=4096)]
"""A path inside a ZIP or an image. Safety rules are checked by the verifier, not here."""

Text = Annotated[str, Strict(), StringConstraints(max_length=1024)]
"""Free text such as a file name or a reason."""

DetailKey = Annotated[str, Strict(), StringConstraints(min_length=1, max_length=64)]
JsonScalar = Annotated[str, Strict()] | SafeInt | Annotated[bool, Strict()] | None
"""A value allowed in a custody entry's details map."""


# ---------------------------------------------------------------------------
# Vocabularies
# ---------------------------------------------------------------------------


class RecordType(StrEnum):
    """Value of the "type" field. Each record type and each tree leaf has its own."""

    INTAKE_CERTIFICATE = "eviseal.intake-certificate"
    INVENTORY = "eviseal.inventory"
    FILE_ENTRY = "eviseal.file-entry"
    CUSTODY_ENTRY = "eviseal.custody-entry"
    CHECKPOINT = "eviseal.checkpoint"
    APPROVAL = "eviseal.approval"
    MANIFEST = "eviseal.manifest"
    PACKAGE_MEMBER = "eviseal.package-member"
    VERIFICATION_REPORT = "eviseal.verification-report"
    RECEIPT = "eviseal.receipt"


class Role(StrEnum):
    """Roles a user can hold on a case (A1 section 1.1, A4 view 13)."""

    SEIZING_OFFICER = "seizing_officer"
    INVESTIGATOR = "investigator"
    LEADER = "leader"
    # Sets up users, cases and team assignments for the pilot. An admin cannot
    # approve requests unless they also hold the leader role on that case.
    ADMIN = "admin"


class GrantAction(StrEnum):
    """What an approval allows. Each action needs its own approval (A4 section 3.3)."""

    ACCESS = "access"
    DOWNLOAD = "download"
    EXPORT = "export"


class CustodyAction(StrEnum):
    """What a custody entry records. Draft list, frozen with the schema."""

    INTAKE = "intake"
    INDEX = "index"
    REQUEST = "request"
    APPROVE = "approve"
    REFUSE = "refuse"
    RELEASE_COPY = "release_copy"
    EXPORT = "export"


class CustodyResult(StrEnum):
    """Outcome of the recorded action. A denied attempt is logged with DENIED."""

    SUCCESS = "success"
    DENIED = "denied"
    FAILED = "failed"


class Coverage(StrEnum):
    """How much of an item eviSeal can vouch for beyond its whole-file hash.

    OPAQUE: preserved and hashed only; internal content is unsupported.
    COMPLETE: the inventory lists every in-scope file under the profile.
    INCOMPLETE: indexing ran but could not read everything in scope.
    """

    OPAQUE = "opaque"
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class FileType(StrEnum):
    """Kinds of entry an image inventory lists. Hard links appear as extra regular rows."""

    REGULAR = "regular"
    SYMLINK = "symlink"


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class Record(BaseModel):
    """Base for every eviSeal JSON object: strict, frozen, no unknown fields.

    Fields are read and written under their JSON names (aliases) only. In Python
    code, pass aliased fields by their JSON name too, for example
    ``FileEntry(type=FileType.REGULAR, ...)``.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        validate_by_name=False,
        validate_by_alias=True,
        serialize_by_alias=True,
    )


class TypedRecord(Record):
    """A record that names its own type and schema."""

    record_type: RecordType = Field(alias="type")
    schema_version: Literal["eviseal-0.1"] = Field(default=SCHEMA_VERSION, alias="schema")


class SignedRecord(TypedRecord):
    """A record signed with Ed25519.

    The signature covers the canonical JSON of every field except "signature",
    including type, schema and signer_key_id (A4 view 07). It is None until
    eviseal.core.codec.sign fills it in.
    """

    signer_key_id: Identifier
    signature: SignatureHex | None = None


# ---------------------------------------------------------------------------
# Sender records (A4 view 02)
# ---------------------------------------------------------------------------


class FileEntry(Record):
    """One row of an image inventory: one path inside a raw ext4 image.

    A regular file carries sha256 and no link_target. A symbolic link carries
    link_target and no sha256; the indexer never follows it. Each hard-link path
    gets its own row with the shared inode.
    """

    path: RecordPath
    inode: ByteCount
    file_type: FileType = Field(alias="type")
    size: ByteCount
    sha256: Sha256Hex | None
    link_target: RecordPath | None


class IntakeCertificate(SignedRecord):
    """System-signed proof of what eviSeal stored at intake.

    sha256 covers every byte of the item. For an indexed image the certificate
    also binds the profile, leaf count and Merkle root. If indexing happens
    later, a linked Inventory record carries them and this certificate stays as
    issued.
    """

    record_type: Literal[RecordType.INTAKE_CERTIFICATE] = Field(
        default=RecordType.INTAKE_CERTIFICATE, alias="type"
    )
    case_id: Identifier
    item_id: Identifier
    version: ItemVersion
    file_name: Text
    size: ByteCount
    sha256: Sha256Hex
    intake_time: UtcTimestamp
    officer: Identifier
    coverage: Coverage
    profile: Identifier | None
    leaf_count: ByteCount | None
    merkle_root: Sha256Hex | None


class Inventory(SignedRecord):
    """System-signed file list of one image version, ordered by UTF-8 path bytes."""

    record_type: Literal[RecordType.INVENTORY] = Field(default=RecordType.INVENTORY, alias="type")
    case_id: Identifier
    item_id: Identifier
    version: ItemVersion
    image_sha256: Sha256Hex
    profile: Identifier
    leaf_count: ByteCount
    merkle_root: Sha256Hex
    files: list[FileEntry]


class CustodyEntry(SignedRecord):
    """One signed event in a case's hash-linked custody log.

    previous_entry_hash is the SHA-256 of the previous signed entry, signature
    included. Entry 1 uses ZERO_HASH.
    """

    record_type: Literal[RecordType.CUSTODY_ENTRY] = Field(
        default=RecordType.CUSTODY_ENTRY, alias="type"
    )
    case_id: Identifier
    entry_number: EntryNumber
    previous_entry_hash: Sha256Hex
    time: UtcTimestamp
    actor: Identifier
    action: CustodyAction
    result: CustodyResult
    item_id: Identifier | None
    version: ItemVersion | None
    request_id: Identifier | None
    # Carries approval_id when a grant applies (A4 section A.1).
    details: dict[DetailKey, JsonScalar]


class Checkpoint(SignedRecord):
    """Signed statement of a case log's tip, delivered outside the ZIP."""

    record_type: Literal[RecordType.CHECKPOINT] = Field(default=RecordType.CHECKPOINT, alias="type")
    case_id: Identifier
    issuer: Identifier
    issue_time: UtcTimestamp
    entry_number: EntryNumber
    entry_hash: Sha256Hex


class Approval(SignedRecord):
    """System-signed grant from the assigned leader for one request.

    The grant is for one requester, item, version and action. The server refuses
    self-approval, and the receiver checks the same rule again (scenario A4).
    """

    record_type: Literal[RecordType.APPROVAL] = Field(default=RecordType.APPROVAL, alias="type")
    approval_id: Identifier
    request_id: Identifier
    case_id: Identifier
    item_id: Identifier
    version: ItemVersion
    requester: Identifier
    approver: Identifier
    approver_role: Role
    permitted_action: GrantAction
    time: UtcTimestamp


class ExtractionClaim(Record):
    """Claim that a ZIP member was extracted from a path inside a source image."""

    source_item_id: Identifier
    source_version: ItemVersion
    path: RecordPath
    size: ByteCount
    sha256: Sha256Hex


class PackageMember(Record):
    """One row of the package tree: one listed ZIP path.

    Every ZIP member except the manifest gets a row. Exhibit rows also name the
    item, version, request, approval and approved investigator.
    """

    path: RecordPath
    size: ByteCount
    sha256: Sha256Hex
    item_id: Identifier | None
    version: ItemVersion | None
    request_id: Identifier | None
    approval_id: Identifier | None
    approved_investigator: Identifier | None
    claim: ExtractionClaim | None


class LogExcerpt(Record):
    """The part of the case log a ZIP carries. It always starts at entry 1."""

    first_entry: Annotated[int, Strict(), Field(ge=1, le=1)] = 1
    last_entry: EntryNumber
    last_entry_hash: Sha256Hex


class Manifest(SignedRecord):
    """System-signed description of one formal export ZIP.

    The manifest and its signature are the only ZIP content left out of the
    package tree, so the record never hashes into its own root.
    """

    record_type: Literal[RecordType.MANIFEST] = Field(default=RecordType.MANIFEST, alias="type")
    sender: Identifier
    recipient: Identifier
    export_actor: Identifier
    case_id: Identifier
    transfer_id: Identifier
    # The policy version the sender declares. The receiver applies its own.
    policy_version: Identifier
    members: list[PackageMember] = Field(min_length=1)
    member_count: ByteCount
    package_root: Sha256Hex
    log_excerpt: LogExcerpt


class TreeLeaf(TypedRecord):
    """Typed wrapper hashed as one Merkle leaf (A4 view 02).

    Wrapping each row with its own type and schema means an image row and a
    package row can never encode to the same leaf bytes.
    """

    record_type: Literal[RecordType.FILE_ENTRY, RecordType.PACKAGE_MEMBER] = Field(alias="type")
    row: FileEntry | PackageMember

    @model_validator(mode="after")
    def _type_matches_row(self) -> Self:
        """Refuse a leaf whose type names one kind of row but wraps the other."""
        expected = FileEntry if self.record_type is RecordType.FILE_ENTRY else PackageMember
        if not isinstance(self.row, expected):
            raise ValueError(f"A {self.record_type} leaf must wrap a {expected.__name__} row.")
        return self


# ---------------------------------------------------------------------------
# Receiver records (A4 view 03)
# ---------------------------------------------------------------------------


class VerificationReport(TypedRecord):
    """The receiver's full account of one verification run.

    report_sha256 is the digest of the canonical report without that field. It
    is None while the report is being built.
    """

    record_type: Literal[RecordType.VERIFICATION_REPORT] = Field(
        default=RecordType.VERIFICATION_REPORT, alias="type"
    )
    archive_sha256: Sha256Hex
    archive_length: ByteCount
    # The policy the receiver actually applied, not the one the manifest declares.
    policy_version: Identifier
    roster_version: Identifier
    checkpoint_sha256: Sha256Hex | None
    checks: list[CheckResult] = Field(min_length=1)
    # Checks that do not apply to this transfer, kept apart from the results.
    inapplicable_checks: list[Identifier]
    decision: Decision
    reasons: list[Text]
    report_sha256: Sha256Hex | None = None


class Receipt(SignedRecord):
    """Detached receipt signed with the receiving team's key (A4 section 3.5).

    case_id and transfer_id hold only authenticated values, or null when the
    receiver could not authenticate them.
    """

    record_type: Literal[RecordType.RECEIPT] = Field(default=RecordType.RECEIPT, alias="type")
    receipt_id: Identifier
    receiver_id: Identifier
    time: UtcTimestamp
    case_id: Identifier | None
    transfer_id: Identifier | None
    archive_sha256: Sha256Hex
    archive_length: ByteCount
    report_sha256: Sha256Hex
    policy_version: Identifier
    decision: Decision
    reasons: list[Text]
