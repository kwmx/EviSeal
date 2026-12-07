"""Tests for the frontend's role rules and HTML pieces.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: UI kit AGENTS.md sections 3 to 5
"""

import re
from collections.abc import Callable

import pytest

from eviseal.contracts.api import ItemVersionView
from eviseal.core.records import Coverage, Role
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
