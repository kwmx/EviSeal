"""Tests for formal export, its refusals, and the named recipients it may go to.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 sections 3.3 to 3.5, views 04, 06 and 08
"""

import stat
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from eviseal.cli.screen import DEFAULT_ZIP_LIMITS, screen_zip
from eviseal.core import approval, codec, custody, package
from eviseal.core.approval import Roster
from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import (
    Approval,
    Checkpoint,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Manifest,
    Role,
)
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.transfers import Transfer, TransferItem
from eviseal.server.db.session import Database
from eviseal.server.services import (
    approvals,
    cases,
    checkpoints,
    custody_log,
    export,
    recipients,
)
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.signing import server_key
from eviseal.server.storage.evidence_store import open_evidence_store
from support.accounts import CreateUser
from support.evidence import store_signed_item
from support.grants import approved_grant
from support.scenarios import expected_outcome

CASE = "case-001"
ITEM = "item-001"
OTHER_ITEM = "item-002"
RECIPIENT = "receiving-team"
NO_LOG_RECIPIENT = "summary-only-team"

ActAs = Callable[[str], RequestContext]


@pytest.fixture
def act_as(fixed_clock: FixedClock) -> ActAs:
    """Return a function that builds a request context for a user."""
    return lambda username: RequestContext(actor=Actor(username=username), clock=fixed_clock)


@pytest.fixture
def team(
    database: Database,
    server_settings: Settings,
    admin_ctx: RequestContext,
    create_user: CreateUser,
    case_with_team: str,
    tmp_path: Path,
) -> str:
    """case-001 with two team leads, someone off the case, two items and two recipients."""
    create_user("leader.two")
    cases.assign_role(database, admin_ctx, case_id=CASE, username="leader.two", role=Role.LEADER)
    create_user("outsider.one")
    store_signed_item(
        database,
        server_settings,
        tmp_path,
        case_id=CASE,
        item_id=ITEM,
        contents={1: b"first exhibit\n" * 100, 2: b"first exhibit v2\n" * 100},
    )
    store_signed_item(
        database,
        server_settings,
        tmp_path,
        case_id=CASE,
        item_id=OTHER_ITEM,
        contents={1: b"second exhibit\n" * 100},
    )
    recipients.add_recipient(
        database,
        admin_ctx,
        case_id=CASE,
        recipient_id=RECIPIENT,
        name="Receiving team",
        full_log_allowed=True,
    )
    recipients.add_recipient(
        database,
        admin_ctx,
        case_id=CASE,
        recipient_id=NO_LOG_RECIPIENT,
        name="Summary-only team",
        full_log_allowed=False,
    )
    return CASE


def grant(
    database: Database,
    settings: Settings,
    clock: FixedClock,
    *,
    item_id: str = ITEM,
    version: int = 1,
    action: str = "export",
    requester: str = "investigator.one",
) -> str:
    return approved_grant(
        database,
        settings,
        clock,
        case_id=CASE,
        item_id=item_id,
        version=version,
        action=action,
        requester=requester,
    )


def run_export(
    database: Database,
    settings: Settings,
    ctx: RequestContext,
    items: list[export.ExportItem],
    *,
    recipient_id: str = RECIPIENT,
    case_id: str = CASE,
) -> export.ExportResult:
    return export.export_transfer(
        database, settings, ctx, case_id=case_id, recipient_id=recipient_id, items=items
    )


def log_of(database: Database) -> list[CustodyEntry]:
    with database.scope() as session:
        return custody_log.case_log(session, CASE)


def released_files(settings: Settings) -> list[Path]:
    """Every file an export could have written: ZIPs, handoff copies and checkpoints."""
    folders = (settings.evidence_dir / "exports", settings.handoff_dir, settings.checkpoint_dir)
    return [
        path
        for folder in folders
        if folder.exists()
        for path in folder.rglob("*")
        if path.is_file()
    ]


def assert_nothing_released(database: Database, settings: Settings) -> None:
    assert released_files(settings) == []
    with database.scope() as session:
        assert session.query(Transfer).count() == 0
    assert not any(
        entry.action == CustodyAction.EXPORT and entry.result == CustodyResult.SUCCESS
        for entry in log_of(database)
    )


# --- A released export --------------------------------------------------------


def test_an_export_releases_a_zip_the_receiver_accepts(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    tmp_path: Path,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)

    result = run_export(
        database,
        server_settings,
        act_as("investigator.one"),
        [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
    )

    # The ZIP is written once in the exports folder and copied to the handoff
    # folder; the checkpoint is published in a folder of its own.
    assert result.zip_path.parent == server_settings.evidence_dir / "exports" / CASE
    assert result.handoff_path.parent == server_settings.handoff_dir / RECIPIENT
    assert result.handoff_path.read_bytes() == result.zip_path.read_bytes()
    assert result.checkpoint_path.is_relative_to(server_settings.checkpoint_dir)
    assert not result.checkpoint_path.is_relative_to(server_settings.handoff_dir)

    # The export entry freezes the log, and the checkpoint signs it.
    log = log_of(database)
    export_entry = log[-1]
    assert (export_entry.action, export_entry.result, export_entry.actor) == (
        CustodyAction.EXPORT,
        CustodyResult.SUCCESS,
        "investigator.one",
    )
    assert export_entry.details == {
        export.TRANSFER_ID_DETAIL: result.transfer_id,
        export.RECIPIENT_DETAIL: RECIPIENT,
    }
    assert result.export_entry == export_entry.entry_number
    assert (result.checkpoint.entry_number, result.checkpoint.entry_hash) == (
        export_entry.entry_number,
        custody.entry_hash(export_entry),
    )
    published = codec.parse_record(result.checkpoint_path.read_bytes(), Checkpoint)
    assert published == result.checkpoint

    # The receiver's own checks accept the handoff copy.
    system = server_key(server_settings, KeyRole.SYSTEM).verification_key()
    keys = {system.key_id: system}
    screened = screen_zip(result.handoff_path, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert screened.result.status == CheckStatus.VERIFIED
    assert screened.frozen.sha256 == result.zip_sha256
    with zipfile.ZipFile(screened.frozen.path) as archive:
        manifest = codec.parse_record(archive.read(package.MANIFEST_PATH), Manifest)
        carried_grant = codec.parse_record(
            archive.read(package.approval_path(approval_id)), Approval
        )
        carried_log = package.parse_custody_log(archive.read(package.CUSTODY_LOG_PATH))
    assert (manifest.sender, manifest.recipient, manifest.export_actor) == (
        server_settings.server_id,
        RECIPIENT,
        "investigator.one",
    )
    assert (manifest.transfer_id, manifest.policy_version) == (
        result.transfer_id,
        server_settings.export_policy_version,
    )
    assert manifest.member_count == result.member_count == 4
    roster = Roster(
        case_id=CASE,
        version="roster-1",
        leaders=frozenset({"leader.one"}),
        investigators=frozenset({"investigator.one"}),
        export_actors=frozenset({"investigator.one"}),
    )
    request_entry = next(e for e in carried_log if e.request_id == carried_grant.request_id)
    for row in (
        codec.verify_with_ring(manifest, keys),
        package.check_members(screened.observed, manifest),
        custody.check_chain(carried_log, manifest.log_excerpt, keys),
        approval.check_leader(carried_grant, roster),
        approval.match_request(carried_grant, request_entry),
        approval.match_item(carried_grant, ITEM, 1, GrantAction.EXPORT),
        approval.check_actor(manifest.export_actor, roster),
    ):
        assert row.status == CheckStatus.VERIFIED, f"{row.check} {row.reason}: {row.message}"

    with database.scope() as session:
        transfer = session.get(Transfer, result.transfer_id)
        assert transfer is not None
        assert (transfer.zip_sha256, transfer.export_entry) == (
            result.zip_sha256,
            result.export_entry,
        )
        assert session.get(TransferItem, (result.transfer_id, ITEM, 1)) is not None


def test_several_items_travel_in_one_zip(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
) -> None:
    first = grant(database, server_settings, fixed_clock)
    second = grant(database, server_settings, fixed_clock, item_id=OTHER_ITEM)
    result = run_export(
        database,
        server_settings,
        act_as("investigator.one"),
        [
            export.ExportItem(item_id=ITEM, version=1, approval_id=first),
            export.ExportItem(item_id=OTHER_ITEM, version=1, approval_id=second),
        ],
    )
    # Two exhibits, their certificates and grants, and the log.
    assert result.member_count == 7


# --- Refusals -----------------------------------------------------------------


# A3 is A4's one sender scenario: an export with an access-only grant. It needs
# the server's export service, so its scenario test lives here rather than in
# tests/scenarios. The download case is the same refusal, tested but not scored.
@pytest.mark.parametrize(
    "action",
    [pytest.param("access", marks=pytest.mark.scenario("A3")), "download"],
)
def test_a3_an_access_or_download_grant_never_exports(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    action: str,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock, action=action)
    entries = len(log_of(database))

    try:
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    except AuthorizationError:
        refused = True
    else:
        refused = False
    blocked = refused and not released_files(server_settings)
    assert ("Release blocked" if blocked else "Released") == expected_outcome("A3")

    assert_nothing_released(database, server_settings)
    log = log_of(database)
    assert len(log) == entries + 1
    denied = log[-1]
    assert (denied.action, denied.result) == (CustodyAction.EXPORT, CustodyResult.DENIED)
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == "A3"
    assert denied.details[approvals.APPROVAL_ID_DETAIL] == approval_id
    assert (denied.item_id, denied.version) == (ITEM, 1)


@pytest.mark.parametrize(
    ("recipient_id", "reason", "named"),
    [
        pytest.param(NO_LOG_RECIPIENT, "recipient_full_log", True, id="no full log"),
        pytest.param("unknown-team", "recipient_not_named", False, id="not named"),
    ],
)
def test_a_recipient_who_may_not_receive_the_full_log_is_blocked_and_logged(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    recipient_id: str,
    reason: str,
    named: bool,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)
    with pytest.raises(AuthorizationError):
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
            recipient_id=recipient_id,
        )
    assert_nothing_released(database, server_settings)
    denied = log_of(database)[-1]
    assert (denied.action, denied.result) == (CustodyAction.EXPORT, CustodyResult.DENIED)
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == reason
    assert (export.RECIPIENT_DETAIL in denied.details) is named


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param("revoked", "revoked", id="revoked grant"),
        pytest.param("another version", "A7", id="A7 another version"),
        pytest.param("another person", "A1", id="A1 another person's grant"),
        pytest.param("team lead left", "A6", id="A6 approver left the case"),
    ],
)
def test_a_grant_that_no_longer_covers_the_export_blocks_it(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
    fixed_clock: FixedClock,
    change: str,
    reason: str,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)
    exporter, version = "investigator.one", 1
    if change == "revoked":
        approvals.revoke_grant(
            database,
            server_settings,
            act_as("leader.two"),
            case_id=CASE,
            approval_id=approval_id,
            reason="No longer needed.",
        )
    elif change == "another version":
        version = 2
    elif change == "another person":
        exporter = "leader.two"
    else:
        cases.remove_role(
            database, admin_ctx, case_id=CASE, username="leader.one", role=Role.LEADER
        )

    with pytest.raises(AuthorizationError):
        run_export(
            database,
            server_settings,
            act_as(exporter),
            [export.ExportItem(item_id=ITEM, version=version, approval_id=approval_id)],
        )
    assert_nothing_released(database, server_settings)
    assert log_of(database)[-1].details[approvals.DENIAL_REASON_DETAIL] == reason


@pytest.mark.parametrize(
    ("username", "reason"),
    [("officer.one", "role"), ("outsider.one", "not_assigned")],
    ids=["seizing officer", "off the case"],
)
def test_only_an_investigator_or_team_lead_may_export(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    username: str,
    reason: str,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)
    with pytest.raises(AuthorizationError):
        run_export(
            database,
            server_settings,
            act_as(username),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    assert_nothing_released(database, server_settings)
    denied = log_of(database)[-1]
    assert (denied.actor, denied.details[approvals.DENIAL_REASON_DETAIL]) == (username, reason)


def test_an_export_from_a_missing_case_reveals_nothing(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    items = [export.ExportItem(item_id=ITEM, version=1, approval_id="approval-0000000000000000")]
    outsider = act_as("outsider.one")
    with pytest.raises(AuthorizationError) as missing:
        run_export(database, server_settings, outsider, items, case_id="case-404")
    with pytest.raises(AuthorizationError) as existing:
        run_export(database, server_settings, outsider, items)
    assert str(missing.value).replace("case-404", CASE) == str(existing.value)


def test_a_changed_original_releases_nothing(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)
    original = open_evidence_store(server_settings).original_path(CASE, ITEM, 1)
    original.chmod(stat.S_IRUSR | stat.S_IWUSR)
    original.write_bytes(b"tampered" + original.read_bytes()[8:])

    with pytest.raises(StorageError):
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    assert_nothing_released(database, server_settings)


def test_a_refusal_at_the_recheck_deletes_the_built_zip(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate access changing between the build and the release: the second
    # check refuses. The built ZIP must go, and the export entry roll back.
    approval_id = grant(database, server_settings, fixed_clock)
    real_verify = approvals.verify_grant
    calls = {"count": 0}

    def changes_on_recheck(*args: object, **kwargs: object) -> Approval:
        calls["count"] += 1
        if calls["count"] > 1:
            raise approvals.GrantRefusedError("revoked", "The grant was revoked.")
        return real_verify(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(approvals, "verify_grant", changes_on_recheck)
    with pytest.raises(AuthorizationError):
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    assert calls["count"] == 2
    assert_nothing_released(database, server_settings)
    assert log_of(database)[-1].details[approvals.DENIAL_REASON_DETAIL] == "revoked"


def test_a_failure_after_the_build_releases_nothing(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval_id = grant(database, server_settings, fixed_clock)

    def full_disk(*args: object) -> Path:
        raise StorageError("Could not stage the transfer for handoff.")

    monkeypatch.setattr(export, "_stage_handoff", full_disk)
    with pytest.raises(StorageError):
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    assert_nothing_released(database, server_settings)


@pytest.mark.parametrize(
    ("items", "message"),
    [
        pytest.param([], "1 to 100", id="no items"),
        pytest.param([export.ExportItem(ITEM, 1, "approval-1")] * 2, "once", id="repeated item"),
        pytest.param(
            [
                export.ExportItem(ITEM, 1, "approval-1"),
                export.ExportItem(OTHER_ITEM, 1, "approval-1"),
            ],
            "once",
            id="repeated grant",
        ),
        pytest.param(
            [export.ExportItem(f"item-{n}", 1, f"approval-{n}") for n in range(101)],
            "1 to 100",
            id="too many",
        ),
        pytest.param([export.ExportItem(ITEM, 2**31, "approval-1")], "whole number", id="version"),
        pytest.param([export.ExportItem("../x", 1, "approval-1")], "Item IDs", id="bad item ID"),
    ],
)
def test_a_malformed_export_is_refused_before_anything_happens(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    items: list[export.ExportItem],
    message: str,
) -> None:
    entries = len(log_of(database))
    with pytest.raises(InvalidRequestError, match=message):
        run_export(database, server_settings, act_as("investigator.one"), items)
    assert len(log_of(database)) == entries


# --- Recipients ---------------------------------------------------------------


def test_only_an_administrator_names_recipients(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
) -> None:
    with pytest.raises(AuthorizationError):
        recipients.add_recipient(
            database,
            act_as("leader.one"),
            case_id=CASE,
            recipient_id="new-team",
            name="New team",
            full_log_allowed=True,
        )
    with pytest.raises(ConflictError):
        recipients.add_recipient(
            database,
            admin_ctx,
            case_id=CASE,
            recipient_id=RECIPIENT,
            name="Again",
            full_log_allowed=True,
        )
    with pytest.raises(NotFoundError):
        recipients.add_recipient(
            database,
            admin_ctx,
            case_id="case-404",
            recipient_id="new-team",
            name="New team",
            full_log_allowed=True,
        )


def test_case_members_list_the_recipients(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    listed = recipients.list_recipients(database, act_as("officer.one"), CASE)
    assert [(row.recipient_id, row.full_log_allowed) for row in listed] == [
        (RECIPIENT, True),
        (NO_LOG_RECIPIENT, False),
    ]
    with pytest.raises(AuthorizationError):
        recipients.list_recipients(database, act_as("outsider.one"), CASE)


def test_nothing_is_visible_to_the_recipient_before_the_commit(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # While the export is still in its unit of work, the ZIP and the
    # checkpoint are only staged; the recipient's folder and the case's
    # checkpoint folder stay empty until the commit.
    approval_id = grant(database, server_settings, fixed_clock)
    seen: dict[str, list[Path]] = {}
    real_issue = checkpoints.issue_checkpoint_in

    def look_first(*args: object) -> Checkpoint:
        recipient_folder = server_settings.handoff_dir / RECIPIENT
        case_folder = server_settings.checkpoint_dir / CASE
        seen["handoff"] = list(recipient_folder.glob("*")) if recipient_folder.exists() else []
        seen["checkpoints"] = list(case_folder.glob("*")) if case_folder.exists() else []
        return real_issue(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(checkpoints, "issue_checkpoint_in", look_first)
    result = run_export(
        database,
        server_settings,
        act_as("investigator.one"),
        [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
    )

    assert seen == {"handoff": [], "checkpoints": []}
    assert result.handoff_path.exists() and result.checkpoint_path.exists()
    staging = server_settings.handoff_dir / export.STAGING_DIR
    assert not any(staging.iterdir())


def test_a_failure_after_staging_publishes_nothing(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    fixed_clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The ZIP is already staged when the checkpoint cannot be signed: the
    # staged copy goes, and the recipient never sees it.
    approval_id = grant(database, server_settings, fixed_clock)

    def no_checkpoint_key(*args: object) -> Checkpoint:
        raise StorageError("The checkpoint key cannot be read.")

    monkeypatch.setattr(checkpoints, "issue_checkpoint_in", no_checkpoint_key)
    with pytest.raises(StorageError):
        run_export(
            database,
            server_settings,
            act_as("investigator.one"),
            [export.ExportItem(item_id=ITEM, version=1, approval_id=approval_id)],
        )
    assert_nothing_released(database, server_settings)
