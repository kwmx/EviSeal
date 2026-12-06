"""Tests for the frontend's role rules and HTML pieces.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: UI kit AGENTS.md sections 3 to 5
"""

import re
from collections.abc import Callable

import pytest

from eviseal.core.records import Role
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
