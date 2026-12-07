"""Tests for the frontend's role rules and HTML pieces.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: UI kit AGENTS.md sections 3 to 5
"""

import re
from collections.abc import Callable
from types import SimpleNamespace

import pytest

from eviseal.contracts.api import CustodyLogEntry, ItemRequestView, ItemVersionView
from eviseal.core.records import (
    Coverage,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Role,
)
from eviseal.frontend import ui
from eviseal.frontend.ui import Banner, Screen

HOSTILE = '<script>alert("x")</script> & <img src=x onerror=alert(1)>'


# ---------------------------------------------------------------------------
# Role rules (AGENTS.md, "What each role sees in the sidebar")
# ---------------------------------------------------------------------------


def test_every_role_has_a_label() -> None:
    assert {role: ui.role_label(role) for role in Role} == {
        Role.SEIZING_OFFICER: "Seizing officer",
        Role.INVESTIGATOR: "Investigator",
        Role.LEADER: "Team lead",
        Role.ADMIN: "Administrator",
    }


@pytest.mark.parametrize(
    ("roles", "screens"),
    [
        pytest.param(
            [Role.SEIZING_OFFICER], [Screen.EVIDENCE, Screen.CUSTODY_LOG], id="seizing-officer"
        ),
        pytest.param(
            [Role.INVESTIGATOR],
            [Screen.EVIDENCE, Screen.REQUESTS, Screen.EXPORTS, Screen.CUSTODY_LOG],
            id="investigator",
        ),
        pytest.param(
            [Role.LEADER],
            [Screen.EVIDENCE, Screen.REQUESTS, Screen.EXPORTS, Screen.CUSTODY_LOG],
            id="team-lead",
        ),
        pytest.param([Role.ADMIN], [], id="administrator"),
        pytest.param([], [], id="no-role"),
        pytest.param(
            [Role.SEIZING_OFFICER, Role.INVESTIGATOR],
            [Screen.EVIDENCE, Screen.REQUESTS, Screen.EXPORTS, Screen.CUSTODY_LOG],
            id="union",
        ),
        pytest.param(
            [Role.ADMIN, Role.SEIZING_OFFICER],
            [Screen.EVIDENCE, Screen.CUSTODY_LOG],
            id="admin-adds-nothing",
        ),
    ],
)
def test_case_screens_follow_the_kit_table(roles: list[Role], screens: list[Screen]) -> None:
    assert ui.case_screens(roles) == screens
    assert ui.can_open_case(roles) == bool(screens)


def test_a_seizing_officer_never_sees_requests_or_exports() -> None:
    screens = ui.case_screens([Role.SEIZING_OFFICER])

    assert Screen.REQUESTS not in screens
    assert Screen.EXPORTS not in screens


def test_every_screen_has_a_title_and_icon() -> None:
    assert set(ui.SCREEN_TITLES) == set(Screen)
    assert set(ui.SCREEN_ICONS) == set(Screen)


def test_ordered_roles_drops_repeats_and_uses_the_kit_order() -> None:
    roles = [Role.ADMIN, Role.LEADER, Role.SEIZING_OFFICER, Role.LEADER]

    assert ui.ordered_roles(roles) == [Role.SEIZING_OFFICER, Role.LEADER, Role.ADMIN]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Test Investigator", "TI"),
        ("test", "T"),
        ("Anna Maria Test", "AT"),
        ("  ", "?"),
        ("", "?"),
        (chr(0x0647) + chr(0x062F) + chr(0x0649), chr(0x0647)),
    ],
)
def test_initials(name: str, expected: str) -> None:
    assert ui.initials(name) == expected


# ---------------------------------------------------------------------------
# Escaping: every value from the API is untrusted
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "markup",
    [
        pytest.param(lambda v: ui.case_cell_html(v, v), id="case-cell"),
        pytest.param(lambda v: ui.side_case_html(v, v), id="side-case"),
        pytest.param(lambda v: ui.top_bar_html(["Cases", v], v), id="top-bar"),
        pytest.param(lambda v: ui.page_heading_html(v, v), id="heading"),
        pytest.param(lambda v: ui.banner_html(Banner("plain", v, v)), id="banner"),
        pytest.param(lambda v: ui.field_error_html(v), id="field-error"),
        pytest.param(lambda v: ui.small_note_html(v), id="note"),
        pytest.param(lambda v: ui.nav_label_html(v), id="nav-label"),
    ],
)
def test_untrusted_text_is_escaped(markup: Callable[[str], str]) -> None:
    html = markup(HOSTILE)

    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert "&amp;" in html


def test_case_cell_shows_title_and_id() -> None:
    html = ui.case_cell_html("Pilot test case", "TEST-0001")

    assert '<span class="es-cell-title">Pilot test case</span>' in html
    assert '<span class="es-mono es-muted">TEST-0001</span>' in html


def test_role_badges_are_plain_and_ordered() -> None:
    html = ui.role_badges_html([Role.LEADER, Role.INVESTIGATOR])

    assert re.findall(r'es-badge--plain">([^<]+)<', html) == ["Investigator", "Team lead"]


def test_top_bar_marks_the_last_crumb_and_names_roles() -> None:
    html = ui.top_bar_html(["Cases", "Pilot test case", "Evidence"], "Test Officer", [Role.LEADER])

    assert "Cases / Pilot test case / <strong>Evidence</strong>" in html
    assert "Test Officer &middot; Team lead" in html
    assert '<span class="es-avatar" aria-hidden="true">TO</span>' in html


def test_top_bar_without_roles_shows_only_the_name() -> None:
    html = ui.top_bar_html(["Cases"], "Test Officer")

    assert "<span>Test Officer</span>" in html


@pytest.mark.parametrize(
    ("kind", "variant"), [("info", "es-banner es-banner--info"), ("plain", 'es-banner"')]
)
def test_banner_variants(kind: str, variant: str) -> None:
    html = ui.banner_html(Banner(kind, "Title", "Text"))  # type: ignore[arg-type]

    assert variant in html
    assert "<strong>Title</strong><p>Text</p>" in html


def test_banner_without_text_has_no_paragraph() -> None:
    assert "<p>" not in ui.banner_html(Banner("plain", "Title"))


# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------


def test_page_styles_load_fonts_from_the_app() -> None:
    styles = ui.page_styles()

    assert styles.startswith("<style>")
    assert styles.endswith("</style>")
    assert 'url("fonts/' not in styles
    assert 'url("app/static/fonts/Cairo-400.woff2")' in styles
    assert "es-signin-panel" in styles
    # The fonts come with the app; nothing loads from another site.
    assert "http://" not in styles
    assert "https://" not in styles


def test_every_font_the_stylesheet_names_is_shipped() -> None:
    names = re.findall(r'url\("app/static/(fonts/[^"]+)"\)', ui.page_styles())

    assert names
    for name in names:
        assert (ui.STATIC_DIR / name).is_file(), name


def test_the_logo_is_shipped() -> None:
    assert ui.LOGO_URL.startswith(ui.STATIC_URL)
    assert (ui.STATIC_DIR / ui.LOGO_URL.removeprefix(ui.STATIC_URL)).is_file()
    assert f'src="{ui.LOGO_URL}"' in ui.brand_html()


def test_font_licences_are_shipped_with_the_fonts() -> None:
    assert (ui.STATIC_DIR / "fonts" / "OFL-Cairo.txt").is_file()
    assert (ui.STATIC_DIR / "fonts" / "OFL-Tajawal.txt").is_file()


# ---------------------------------------------------------------------------
# Evidence list
# ---------------------------------------------------------------------------


def version_view(file_name: str = "phone.img", **changes: object) -> ItemVersionView:
    fields: dict[str, object] = {
        "case_id": "case-001",
        "item_id": "item-0123456789ab",
        "version": 1,
        "file_name": file_name,
        "size": 4,
        "sha256": "ab" * 32,
        "officer": "officer.one",
        "intake_time": "2026-12-07T09:30:00Z",
        "coverage": Coverage.OPAQUE,
        "acquisition_details": None,
    }
    fields.update(changes)
    return ItemVersionView.model_validate(fields)


@pytest.mark.parametrize(
    ("size", "text"),
    [
        (0, "0 bytes"),
        (1, "1 byte"),
        (1023, "1023 bytes"),
        (1024, "1 KiB"),
        (1536, "1.5 KiB"),
        (318 * 1024**2, "318 MiB"),
        (8 * 1024**2, "8 MiB"),
        (5 * 1024**3, "5 GiB"),
        (3 * 1024**5, "3072 TiB"),
    ],
)
def test_format_size(size: int, text: str) -> None:
    assert ui.format_size(size) == text


def test_short_hash_keeps_both_ends() -> None:
    digest = "ca7cfcff" + "0" * 48 + "c7152e37"

    assert ui.short_hash(digest) == "ca7cfcff" + chr(0x2026) + "c7152e37"
    assert ui.short_hash("abc") == "abc"


@pytest.mark.parametrize(
    ("coverage", "marker"),
    [
        (Coverage.COMPLETE, 'es-badge--ok">Indexed'),
        (Coverage.INCOMPLETE, 'es-badge--hold">Coverage incomplete'),
        (Coverage.OPAQUE, 'es-muted">Not indexed'),
    ],
)
def test_coverage_html(coverage: Coverage, marker: str) -> None:
    assert marker in ui.coverage_html(coverage)


@pytest.mark.parametrize(
    ("query", "found"),
    [
        ("", True),
        ("   ", True),
        ("PHONE", True),
        ("0123456789", True),
        ("abab", True),
        ("laptop", False),
    ],
)
def test_matches(query: str, found: bool) -> None:
    assert ui.matches(version_view(), query) == found


@pytest.mark.parametrize(
    ("count", "roles", "expected"),
    [
        (
            1,
            [Role.INVESTIGATOR],
            "1 item in this case. Seeing an item here doesn't let you open it. "
            "Ask for a copy and the team lead decides.",
        ),
        (0, [Role.LEADER], "0 items in this case."),
        (
            3,
            [Role.SEIZING_OFFICER],
            "3 items in this case. Seeing an item here doesn't let you open it.",
        ),
    ],
)
def test_evidence_subtitle(count: int, roles: list[Role], expected: str) -> None:
    subtitle = ui.evidence_subtitle(count, roles)

    assert subtitle.startswith(expected)
    if roles == [Role.SEIZING_OFFICER]:
        assert subtitle == expected


def test_evidence_table_escapes_the_file_name() -> None:
    html = ui.evidence_table_html([version_view(HOSTILE)])

    assert "<script" not in html
    assert "<img" not in html
    assert '<th scope="col">SHA-256 at intake</th>' in html
    assert "item-0123456789ab &middot; v1" in html


# ---------------------------------------------------------------------------
# Evidence in Arabic (mockup evidence-ar.html)
# ---------------------------------------------------------------------------

AR = ui.Language.AR


def test_every_language_has_every_word() -> None:
    english, arabic = ui.EVIDENCE_WORDS[ui.Language.EN], ui.EVIDENCE_WORDS[AR]

    assert set(ui.EVIDENCE_WORDS) == set(ui.Language)
    assert english.switch_lang == AR
    assert arabic.switch_lang == ui.Language.EN
    assert set(arabic.coverage) == set(english.coverage) == set(Coverage)
    assert set(arabic.actions) == set(english.actions) == set(GrantAction)
    assert english.actions == ui.ACTION_LABELS


def test_every_role_has_an_arabic_label() -> None:
    labels = {role: ui.role_label(role, AR) for role in Role}

    assert labels[Role.INVESTIGATOR] == "محقق"
    assert labels[Role.LEADER] == "قائد الفريق"
    assert all(labels.values())
    assert len(set(labels.values())) == len(Role)


@pytest.mark.parametrize(
    ("count", "expected"),
    [
        (0, "لا توجد عناصر في هذه القضية."),
        (1, "في هذه القضية عنصر واحد."),
        (2, "في هذه القضية عنصران."),
        (3, "في هذه القضية 3 عناصر."),
        (10, "في هذه القضية 10 عناصر."),
        (11, "في هذه القضية 11 عنصرًا."),
        (99, "في هذه القضية 99 عنصرًا."),
        (100, "في هذه القضية 100 عنصر."),
        (102, "في هذه القضية 102 عنصر."),
        (103, "في هذه القضية 103 عناصر."),
        (111, "في هذه القضية 111 عنصرًا."),
    ],
)
def test_arabic_item_count(count: int, expected: str) -> None:
    assert ui.item_count(count, AR) == expected


def test_arabic_subtitle_tells_only_requesters_how_to_get_a_copy() -> None:
    lead = ui.evidence_subtitle(2, [Role.LEADER], AR)
    officer = ui.evidence_subtitle(2, [Role.SEIZING_OFFICER], AR)

    assert lead == (
        "في هذه القضية عنصران. ظهور العنصر في القائمة لا يعني أن بإمكانك فتحه. "
        "اطلب نسخة وسيقرر قائد الفريق."
    )
    assert officer == "في هذه القضية عنصران. ظهور العنصر في القائمة لا يعني أن بإمكانك فتحه."


@pytest.mark.parametrize(
    ("size", "text"),
    [(1, "بايت واحد"), (512, "512 بايت"), (2 * 1024 * 1024, "2 MiB")],
)
def test_arabic_sizes(size: int, text: str) -> None:
    assert ui.format_size(size, AR) == text


def test_arabic_table_keeps_values_left_to_right_and_escaped() -> None:
    html = ui.evidence_table_html([version_view(HOSTILE)], AR)

    assert "<script" not in html
    assert "<img" not in html
    assert '<th scope="col">SHA-256 عند الاستلام</th>' in html
    assert '<th scope="col" class="es-num">الحجم</th>' in html
    assert '<span dir="auto">' in html
    assert '<span class="es-cell-title es-mono">&lt;script&gt;' in html
    assert '<span class="es-mono es-muted">item-0123456789ab &middot; v1</span>' in html
    assert 'es-muted">غير مفهرسة' in html


def test_arabic_top_bar() -> None:
    html = ui.top_bar_html(
        ["القضايا", HOSTILE, "الأدلة"], HOSTILE, [Role.LEADER, Role.INVESTIGATOR], AR
    )

    assert 'aria-label="مسار التنقل"' in html
    assert "محقق، قائد الفريق" in html
    assert "<script" not in html


def test_in_language_marks_only_arabic() -> None:
    assert ui.in_language("<p>x</p>", ui.Language.EN) == "<p>x</p>"
    assert ui.in_language("<p>x</p>", AR) == '<div lang="ar" dir="rtl"><p>x</p></div>'


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------


def request_view(text: str = "Check the file list.", **changes: object) -> ItemRequestView:
    fields: dict[str, object] = {
        "request_id": "req-0001",
        "case_id": "TEST-0001",
        "item_id": "item-0123456789ab",
        "version": 2,
        "action": "download",
        "reason": text,
        "requester": "test-investigator",
        "requested_at": "2026-12-07T10:00:00Z",
        "status": "pending",
        "decided_by": None,
        "decided_at": None,
        "decision_note": None,
        "approval_id": None,
        "revoked_by": None,
        "revoked_at": None,
        "revocation_reason": None,
    }
    fields.update(changes)
    return ItemRequestView.model_validate(fields)


def test_every_action_has_kit_words() -> None:
    assert set(ui.ACTION_LABELS) == set(GrantAction)
    assert set(ui.ACTION_NOUNS) == set(GrantAction)
    assert set(ui.ACTION_SCOPE) == set(GrantAction)
    assert ui.ACTION_LABELS[GrantAction.DOWNLOAD] == "Download a copy"
    assert ui.ACTION_LABELS[GrantAction.EXPORT] == "Export to another team"
    # The kit has no word for access, so the form offers only these two.
    assert ui.REQUESTABLE_ACTIONS == (GrantAction.DOWNLOAD, GrantAction.EXPORT)


@pytest.mark.parametrize(
    ("status", "badge"),
    [
        ("pending", '<span class="es-badge es-badge--info">Waiting for team lead</span>'),
        ("approved", '<span class="es-badge es-badge--ok">Approved</span>'),
        ("refused", '<span class="es-badge es-badge--no">Refused</span>'),
        ("revoked", '<span class="es-badge es-badge--no">Approval withdrawn</span>'),
    ],
)
def test_request_status_uses_the_kit_words(status: str, badge: str) -> None:
    assert ui.request_status_html(status) == badge


@pytest.mark.parametrize(
    ("timestamp", "shown"),
    [
        ("2026-12-07T10:00:00Z", "2026-12-07 10:00 UTC"),
        ("2026-12-07T13:00:00+03:00", "2026-12-07 10:00 UTC"),
        ("2026-12-07T10:00:00.123", "2026-12-07 10:00 UTC"),
        ("not a time", "not a time"),
    ],
)
def test_format_time(timestamp: str, shown: str) -> None:
    assert ui.format_time(timestamp) == shown


def test_requester_cell_marks_your_own_request() -> None:
    request = request_view()

    assert "test-investigator (you)" in ui.requester_cell_html(request, "test-investigator")
    assert "(you)" not in ui.requester_cell_html(request, "test-lead")
    assert "2026-12-07 10:00 UTC" in ui.requester_cell_html(request, "test-lead")


def test_request_item_cell_uses_the_file_name_when_known() -> None:
    request = request_view()

    named = ui.request_item_cell_html(request, {"item-0123456789ab": "phone.img"})
    unnamed = ui.request_item_cell_html(request, {})

    assert '<span class="es-cell-title">phone.img</span>' in named
    assert "item-0123456789ab &middot; v2" in named
    assert '<span class="es-cell-title">item-0123456789ab</span>' in unnamed


def test_text_cell_without_text_says_so() -> None:
    assert "None given" in ui.text_cell_html(None)
    assert "None given" in ui.text_cell_html("")


def test_decision_cell_of_a_refusal() -> None:
    request = request_view(
        status="refused",
        decided_by="test-lead",
        decided_at="2026-12-07T11:00:00Z",
        decision_note="Wrong version.",
    )

    html = ui.decision_cell_html(request)

    assert "Refused</span>" in html
    assert "Refused by test-lead, 2026-12-07 11:00 UTC" in html
    assert "Wrong version." in html


def test_decision_cell_of_a_withdrawn_approval() -> None:
    request = request_view(
        status="revoked",
        decided_by="test-lead",
        decided_at="2026-12-07T11:00:00Z",
        approval_id="apr-0001",
        revoked_by="other-lead",
        revoked_at="2026-12-07T12:00:00Z",
        revocation_reason="Sent to the wrong team.",
    )

    html = ui.decision_cell_html(request)

    assert "Approval withdrawn" in html
    assert "Approved by test-lead, 2026-12-07 11:00 UTC" in html
    assert "Withdrawn by other-lead, 2026-12-07 12:00 UTC" in html
    assert "Sent to the wrong team." in html


@pytest.mark.parametrize(
    ("action", "approve", "title"),
    [
        (GrantAction.DOWNLOAD, True, "Approve this download?"),
        (GrantAction.EXPORT, False, "Refuse this export?"),
        (GrantAction.ACCESS, True, "Approve this access request?"),
    ],
)
def test_decision_title(action: GrantAction, approve: bool, title: str) -> None:
    assert ui.decision_title(request_view(action=action), approve=approve) == title


def test_approve_details_list_what_the_grant_covers() -> None:
    html = ui.approve_details_html(request_view(), {"item-0123456789ab": "phone.img"})

    assert "<dt>For</dt><dd>test-investigator</dd>" in html
    assert "<dt>Allows</dt><dd>One working copy of this version</dd>" in html
    assert "<dt>Doesn't allow</dt><dd>Other versions, other items, or an export</dd>" in html


@pytest.mark.parametrize(
    "markup",
    [
        pytest.param(lambda r: ui.requester_cell_html(r, "x"), id="requester"),
        pytest.param(lambda r: ui.request_item_cell_html(r, {r.item_id: HOSTILE}), id="item"),
        pytest.param(lambda r: ui.text_cell_html(r.reason), id="reason"),
        pytest.param(ui.decision_cell_html, id="decision"),
        pytest.param(lambda r: ui.approve_details_html(r, {r.item_id: HOSTILE}), id="approve"),
    ],
)
def test_request_text_is_escaped(markup: Callable[[ItemRequestView], str]) -> None:
    request = request_view(
        HOSTILE,
        requester=HOSTILE,
        status="revoked",
        decided_by=HOSTILE,
        decided_at="2026-12-07T11:00:00Z",
        decision_note=HOSTILE,
        approval_id="apr-0001",
        revoked_by=HOSTILE,
        revoked_at=HOSTILE,
        revocation_reason=HOSTILE,
    )

    html = markup(request)

    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_an_unknown_request_status_shows_as_a_plain_escaped_badge() -> None:
    html = ui.request_status_html("<b>expired</b>")

    assert html == '<span class="es-badge es-badge--plain">&lt;b&gt;expired&lt;/b&gt;</span>'


# ---------------------------------------------------------------------------
# Custody log
# ---------------------------------------------------------------------------


def log_entry(
    action: CustodyAction, result: CustodyResult, details: dict[str, str] | None = None
) -> CustodyEntry:
    return CustodyEntry(
        case_id="TEST-0001",
        entry_number=2,
        previous_entry_hash="00" * 32,
        time="2026-12-07T09:30:00Z",
        actor="test-user",
        action=action,
        result=result,
        item_id="item-0000000000a1",
        version=1,
        request_id=None,
        details=details or {},
        signer_key_id="system-test",
    )


DONE = CustodyResult.SUCCESS
DENIED = CustodyResult.DENIED


@pytest.mark.parametrize(
    ("action", "result", "details", "text"),
    [
        (CustodyAction.INTAKE, DONE, {}, "Registered evidence and received an intake certificate"),
        (CustodyAction.INTAKE, CustodyResult.FAILED, {}, "Tried to register evidence"),
        (
            CustodyAction.INDEX,
            DONE,
            {"coverage": "complete"},
            "Indexed the files in the image, coverage complete",
        ),
        (CustodyAction.REQUEST, DONE, {"permitted_action": "download"}, "Asked for a download"),
        (
            CustodyAction.REQUEST,
            DENIED,
            {"permitted_action": "access"},
            "Tried to ask for access to the contents",
        ),
        (CustodyAction.APPROVE, DONE, {"permitted_action": "export"}, "Approved an export"),
        (CustodyAction.REFUSE, DONE, {"permitted_action": "export"}, "Refused an export"),
        (
            CustodyAction.REFUSE,
            DONE,
            {"permitted_action": "download", "approval_id": "apr-0001"},
            "Withdrew the approval of a download",
        ),
        (CustodyAction.RELEASE_COPY, DONE, {}, "Released a working copy"),
        (CustodyAction.RELEASE_COPY, DENIED, {}, "Tried to download a working copy"),
        (CustodyAction.EXPORT, DONE, {"recipient": "lab-b"}, "Exported to lab-b"),
        (CustodyAction.EXPORT, DENIED, {}, "Tried to export"),
        (CustodyAction.APPROVE, DONE, {"permitted_action": "unknown"}, "Approved a copy"),
    ],
)
def test_custody_event_text(
    action: CustodyAction, result: CustodyResult, details: dict[str, str], text: str
) -> None:
    assert ui.custody_event_text(log_entry(action, result, details)) == text


def test_an_action_added_later_is_named_as_recorded() -> None:
    entry = log_entry(CustodyAction.EXPORT, DONE, {"recipient": "lab-b"})
    # Stands in for a CustodyAction member this screen does not know yet.
    later = entry.model_copy(update={"action": SimpleNamespace(value="seal")})

    text = ui.custody_event_text(later)

    assert text == "Recorded the action seal"
    assert "Export" not in text


def test_the_log_table_escapes_details_and_shortens_hashes() -> None:
    entry = log_entry(CustodyAction.EXPORT, DONE, {"recipient": "<script>x</script>"})
    row = CustodyLogEntry(entry=entry, entry_hash="ab" * 32)

    table = ui.custody_table_html([row])

    assert "<script>" not in table
    assert "&lt;script&gt;" in table
    assert ui.short_hash("ab" * 32) in table
