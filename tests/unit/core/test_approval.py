"""Tests for the approval checks in eviseal.core.approval.

Each test starts from the N1 transfer's signed export grant and its logged
request, then changes one thing. The failure reasons are the A4 scenario IDs
(Appendix B.4) where one applies.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3 and Appendix B.4
"""

from pathlib import Path

import pytest

from eviseal.core import approval
from eviseal.core.approval import Roster
from eviseal.core.records import (
    Approval,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Role,
)
from eviseal.core.results import CheckResult, CheckStatus
from support.transfers import (
    CASE_ID,
    INVESTIGATOR,
    ITEM_ID,
    LEADER,
    OFFICER,
    VERSION,
    N1Transfer,
    build_n1,
)

ROSTER = Roster(
    case_id=CASE_ID,
    version="roster-1",
    leaders=frozenset({LEADER}),
    investigators=frozenset({INVESTIGATOR, "investigator.two"}),
    export_actors=frozenset({INVESTIGATOR}),
)


@pytest.fixture(scope="module")
def n1(tmp_path_factory: pytest.TempPathFactory) -> N1Transfer:
    return build_n1(tmp_path_factory.mktemp("n1"))


@pytest.fixture
def grant(n1: N1Transfer) -> Approval:
    return n1.approval


@pytest.fixture
def request_event(n1: N1Transfer) -> CustodyEntry:
    event = n1.custody_log[1]
    assert event.action is CustodyAction.REQUEST
    return event


def outcome(result: CheckResult) -> tuple[CheckStatus, str]:
    return result.status, result.reason


VERIFIED = (CheckStatus.VERIFIED, "ok")


def test_n1_grant_passes_every_check(grant: Approval, request_event: CustodyEntry) -> None:
    assert outcome(approval.check_leader(grant, ROSTER)) == VERIFIED
    assert outcome(approval.match_request(grant, request_event)) == VERIFIED
    assert outcome(approval.match_item(grant, ITEM_ID, VERSION, GrantAction.EXPORT)) == VERIFIED
    assert outcome(approval.check_actor(INVESTIGATOR, ROSTER)) == VERIFIED


def test_results_use_stable_check_names(grant: Approval, request_event: CustodyEntry) -> None:
    assert approval.check_leader(grant, ROSTER).check == "approval_leader"
    assert approval.match_request(grant, request_event).check == "approval_request"
    assert approval.match_item(grant, ITEM_ID, VERSION, GrantAction.EXPORT).check == (
        "approval_item"
    )
    assert approval.check_actor(INVESTIGATOR, ROSTER).check == "export_actor"


# ---------------------------------------------------------------------------
# check_leader: A4, A5, A6
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"approver": INVESTIGATOR}, "A4"),  # the requester approved their own request
        ({"approver_role": Role.INVESTIGATOR}, "A5"),  # the grant records another role
        ({"approver": "investigator.two"}, "A5"),  # on the case, but not as a leader
        ({"approver": "leader.elsewhere"}, "A6"),  # not on this case at all
        ({"case_id": "case-002"}, "case_mismatch"),
    ],
)
def test_check_leader_refuses_the_wrong_approver(
    grant: Approval, changes: dict[str, object], reason: str
) -> None:
    result = approval.check_leader(grant.model_copy(update=changes), ROSTER)
    assert outcome(result) == (CheckStatus.FAILED, reason)


def test_self_approval_is_caught_even_for_a_listed_leader(grant: Approval) -> None:
    # A leader who requested an item still cannot approve it.
    roster = Roster(CASE_ID, "roster-1", frozenset({LEADER}), frozenset(), frozenset())
    own = grant.model_copy(update={"requester": LEADER})
    assert outcome(approval.check_leader(own, roster)) == (CheckStatus.FAILED, "A4")


def test_officer_is_neither_leader_nor_assigned_here(grant: Approval) -> None:
    result = approval.check_leader(grant.model_copy(update={"approver": OFFICER}), ROSTER)
    assert outcome(result) == (CheckStatus.FAILED, "A6")


# ---------------------------------------------------------------------------
# match_request: A1, A7 and request identity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"actor": "investigator.two"}, "A1"),  # someone else made the logged request
        ({"version": VERSION + 1}, "A7"),
        ({"item_id": "item-999"}, "item_mismatch"),
        ({"request_id": "request-999"}, "request_mismatch"),
        ({"case_id": "case-002"}, "request_mismatch"),
        ({"details": {"permitted_action": "access"}}, "action_mismatch"),
        ({"details": {}}, "action_mismatch"),
        ({"action": CustodyAction.APPROVE}, "not_a_request"),
        ({"result": CustodyResult.DENIED}, "not_a_request"),
    ],
)
def test_match_request_refuses_a_grant_that_disagrees_with_the_log(
    grant: Approval, request_event: CustodyEntry, changes: dict[str, object], reason: str
) -> None:
    event = request_event.model_copy(update=changes)
    assert outcome(approval.match_request(grant, event)) == (CheckStatus.FAILED, reason)


# ---------------------------------------------------------------------------
# match_item: A3, A3r, A7
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("item_id", "version", "action", "reason"),
    [
        (ITEM_ID, VERSION + 1, GrantAction.EXPORT, "A7"),
        ("item-999", VERSION, GrantAction.EXPORT, "item_mismatch"),
    ],
)
def test_match_item_needs_the_exact_item_and_version(
    grant: Approval, item_id: str, version: int, action: GrantAction, reason: str
) -> None:
    result = approval.match_item(grant, item_id, version, action)
    assert outcome(result) == (CheckStatus.FAILED, reason)


@pytest.mark.parametrize("granted", [GrantAction.ACCESS, GrantAction.DOWNLOAD])
def test_access_or_download_grant_never_covers_an_export(
    grant: Approval, granted: GrantAction
) -> None:
    # A3 at the sender, A3r when such a ZIP reaches the receiver anyway.
    narrow = grant.model_copy(update={"permitted_action": granted})
    result = approval.match_item(narrow, ITEM_ID, VERSION, GrantAction.EXPORT)
    assert outcome(result) == (CheckStatus.FAILED, "A3")


def test_export_grant_does_not_cover_a_download(grant: Approval) -> None:
    result = approval.match_item(grant, ITEM_ID, VERSION, GrantAction.DOWNLOAD)
    assert outcome(result) == (CheckStatus.FAILED, "A3")


def test_failure_messages_stay_short_for_odd_caller_input(grant: Approval) -> None:
    result = approval.match_item(grant, "x" * 10_000, 10**600, GrantAction.EXPORT)
    assert result.status is CheckStatus.FAILED
    assert len(result.message) < 500


# ---------------------------------------------------------------------------
# check_actor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("actor", [LEADER, OFFICER, "", "x" * 10_000])
def test_only_listed_export_actors_may_export(actor: str) -> None:
    result = approval.check_actor(actor, ROSTER)
    assert outcome(result) == (CheckStatus.FAILED, "unauthorized_export_actor")
    assert len(result.message) < 500


def test_signed_grants_from_the_helper_still_verify(tmp_path: Path) -> None:
    # approval_changes is how scenario tests build faulty grants; they stay signed.
    faulty = build_n1(tmp_path, approval_changes={"approver": INVESTIGATOR}).approval
    assert outcome(approval.check_leader(faulty, ROSTER)) == (CheckStatus.FAILED, "A4")


def test_actions_and_roles_may_arrive_as_plain_strings(
    grant: Approval, request_event: CustodyEntry
) -> None:
    # A verifier may read these from its policy file or a parsed manifest.
    assert outcome(approval.match_item(grant, ITEM_ID, VERSION, "export")) == VERIFIED  # type: ignore[arg-type]
    assert outcome(approval.match_item(grant, ITEM_ID, VERSION, "access")) == (  # type: ignore[arg-type]
        CheckStatus.FAILED,
        "A3",
    )
    loose_event = request_event.model_copy(update={"action": "request", "result": "success"})
    assert outcome(approval.match_request(grant, loose_event)) == VERIFIED
    loose_grant = grant.model_copy(update={"approver_role": "leader", "permitted_action": "export"})
    assert outcome(approval.check_leader(loose_grant, ROSTER)) == VERIFIED
    assert outcome(approval.match_request(loose_grant, request_event)) == VERIFIED
