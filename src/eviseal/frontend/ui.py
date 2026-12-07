"""HTML pieces and role rules for the Streamlit frontend.

Streamlit draws the inputs and buttons. Everything else on a screen is HTML
built here with the UI kit's ``es-`` classes, so each piece can be tested
without a browser. Every value from the API passes through ``html.escape``
before it enters the markup: case titles and display names are typed by
people, and the kit treats them as untrusted.

Which sidebar entries a person sees follows the kit's role table (AGENTS.md,
"What each role sees in the sidebar"). The backend still checks every request;
hiding an entry only keeps people away from screens they cannot use.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md sections 3 to 5, mockup-pilot sign-in.html and cases.html
"""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from html import escape
from pathlib import Path
from typing import Final, Literal

from eviseal.contracts.api import ItemVersionView
from eviseal.core.records import Coverage, Role

ROLE_LABELS: Final[dict[Role, str]] = {
    Role.SEIZING_OFFICER: "Seizing officer",
    Role.INVESTIGATOR: "Investigator",
    Role.LEADER: "Team lead",
    Role.ADMIN: "Administrator",
}

# Roles that work with a case's evidence. An administrator sets cases up but has
# no access to their items (A4 view 13), so the role opens nothing on its own.
CASE_WORK_ROLES: Final = frozenset({Role.SEIZING_OFFICER, Role.INVESTIGATOR, Role.LEADER})
# Roles that ask for copies and exports. A seizing officer registers evidence
# and never sees Requests or Exports.
REQUEST_ROLES: Final = frozenset({Role.INVESTIGATOR, Role.LEADER})


class Screen(StrEnum):
    """Screens a signed-in person can be on."""

    CASES = "cases"
    EVIDENCE = "evidence"
    REQUESTS = "requests"
    EXPORTS = "exports"
    CUSTODY_LOG = "custody-log"


SCREEN_TITLES: Final[dict[Screen, str]] = {
    Screen.CASES: "Cases",
    Screen.EVIDENCE: "Evidence",
    Screen.REQUESTS: "Requests",
    Screen.EXPORTS: "Exports",
    Screen.CUSTODY_LOG: "Custody log",
}

# Material icons for the sidebar buttons, matching the kit's drawings.
SCREEN_ICONS: Final[dict[Screen, str]] = {
    Screen.CASES: ":material/folder:",
    Screen.EVIDENCE: ":material/inventory_2:",
    Screen.REQUESTS: ":material/inbox:",
    Screen.EXPORTS: ":material/upload:",
    Screen.CUSTODY_LOG: ":material/list:",
}

# The kit's stylesheet, fonts and logo, and this app's Streamlit fixes.
STATIC_DIR: Final = Path(__file__).parent / "static"
# Streamlit serves STATIC_DIR at this path (server.enableStaticServing).
STATIC_URL: Final = "app/static/"

# The kit's logo mark for navy backgrounds. Streamlit removes inline SVG from
# HTML, so the mark loads as an image from the app's static route.
LOGO_URL: Final = f"{STATIC_URL}eviseal-mark-on-navy.svg"


@dataclass(frozen=True)
class Banner:
    """A message box.

    ``kind`` is "info" (blue) or "plain". Green, amber and red banners are
    kept for decisions and check results, so problems such as a backend that
    is down use the plain one.
    """

    kind: Literal["info", "plain"]
    title: str
    text: str = ""


# Hides the sidebar and its toggle on screens without navigation.
HIDE_SIDEBAR: Final = (
    '<style>[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], '
    '[data-testid="stExpandSidebarButton"] { display: none; }</style>'
)


@cache
def page_styles() -> str:
    """Return the kit's stylesheet and the Streamlit fixes as one style block.

    The kit links its fonts as fonts/<name>; here they come from the static
    route instead. The files are read once per server process.
    """
    kit = (STATIC_DIR / "eviseal.css").read_text(encoding="utf-8")
    kit = kit.replace('url("fonts/', f'url("{STATIC_URL}fonts/')
    local = (STATIC_DIR / "frontend.css").read_text(encoding="utf-8")
    return f"<style>{kit}\n{local}</style>"


def role_label(role: Role) -> str:
    """Return the name the kit uses for ``role``."""
    return ROLE_LABELS[role]


def ordered_roles(roles: Iterable[Role]) -> list[Role]:
    """Return ``roles`` without repeats, in the kit's order."""
    held = set(roles)
    return [role for role in ROLE_LABELS if role in held]


def case_screens(roles: Collection[Role]) -> list[Screen]:
    """Return the case entries a person with ``roles`` sees, in sidebar order.

    Deny by default: a role not named in the kit's table adds nothing, and a
    person with several roles sees the union.
    """
    held = set(roles)
    screens: list[Screen] = []
    if held & CASE_WORK_ROLES:
        screens.append(Screen.EVIDENCE)
    if held & REQUEST_ROLES:
        screens.extend((Screen.REQUESTS, Screen.EXPORTS))
    if held & CASE_WORK_ROLES:
        screens.append(Screen.CUSTODY_LOG)
    return screens


def can_open_case(roles: Collection[Role]) -> bool:
    """Return True if ``roles`` give at least one screen inside a case."""
    return bool(case_screens(roles))


def initials(display_name: str) -> str:
    """Return up to two initials for the avatar, or "?" for a blank name."""
    words = display_name.split()
    if not words:
        return "?"
    letters = words[0][0] + (words[-1][0] if len(words) > 1 else "")
    return letters.upper()


def brand_html(*, size: int = 30, wordmark_px: int | None = None) -> str:
    """Return the logo mark and wordmark for a navy background."""
    style = f' style="font-size: {wordmark_px}px"' if wordmark_px else ""
    return (
        f'<div class="es-brand"><img src="{LOGO_URL}" width="{size}" height="{size}" alt="">'
        f'<span class="es-wordmark"{style}>evi<b>Seal</b></span></div>'
    )


def sign_in_panel_html() -> str:
    """Return the navy panel beside the sign-in form (mockup sign-in.html)."""
    return (
        '<div class="es-signin-panel">'
        f"{brand_html(size=40, wordmark_px=26)}"
        '<div class="es-signin-copy">'
        '<p class="es-signin-lead">Evidence intake, approvals and formal handoff.</p>'
        "<p>Originals stay unchanged. Every action is signed into the case's custody "
        "log. A receiving team can check a handoff on its own computer.</p></div>"
        '<p class="es-xs">Pilot build. Use synthetic or public test data only.</p></div>'
    )


def page_heading_html(title: str, subtitle: str = "") -> str:
    """Return the page's one ``<h1>`` and an optional subtitle."""
    sub = f'<p class="es-sub">{escape(subtitle)}</p>' if subtitle else ""
    return f'<div><h1 class="es-h1">{escape(title)}</h1>{sub}</div>'


def top_bar_html(crumbs: Iterable[str], display_name: str, roles: Iterable[Role] = ()) -> str:
    """Return the header with breadcrumbs and the signed-in person.

    The last crumb is the current page. ``roles`` are the person's roles on
    the current case, shown after their name.
    """
    parts = [escape(crumb) for crumb in crumbs]
    if parts:
        parts[-1] = f"<strong>{parts[-1]}</strong>"
    who = escape(display_name)
    labels = [role_label(role) for role in ordered_roles(roles)]
    if labels:
        who += " &middot; " + escape(", ".join(labels))
    return (
        '<header class="es-top">'
        f'<nav class="es-crumbs" aria-label="Breadcrumb">{" / ".join(parts)}</nav>'
        f'<div class="es-user"><span class="es-avatar" aria-hidden="true">'
        f"{escape(initials(display_name))}</span><span>{who}</span></div></header>"
    )


def role_badges_html(roles: Iterable[Role]) -> str:
    """Return one plain badge per role."""
    return " ".join(
        f'<span class="es-badge es-badge--plain">{escape(role_label(role))}</span>'
        for role in ordered_roles(roles)
    )


def case_cell_html(title: str, case_id: str) -> str:
    """Return a case's title with its ID under it."""
    return (
        f'<span class="es-cell-title">{escape(title)}</span>'
        f'<span class="es-mono es-muted">{escape(case_id)}</span>'
    )


def current_case_badge_html() -> str:
    """Return the badge that marks the case already open."""
    return '<span class="es-badge es-badge--info">Current case</span>'


def side_case_html(title: str, case_id: str) -> str:
    """Return the sidebar's Current case block."""
    return (
        '<div class="es-side-case"><span>Current case</span>'
        f'<strong>{escape(title)}</strong><span class="es-mono">{escape(case_id)}</span></div>'
    )


def nav_label_html(text: str) -> str:
    """Return a small heading over a group of sidebar entries."""
    return f'<span class="es-nav-label">{escape(text)}</span>'


def side_foot_html() -> str:
    """Return the note at the bottom of the sidebar."""
    return '<p class="es-side-foot">Pilot build. Test data only.</p>'


def banner_html(banner: Banner) -> str:
    """Return a kit banner."""
    text = f"<p>{escape(banner.text)}</p>" if banner.text else ""
    variant = " es-banner--info" if banner.kind == "info" else ""
    return (
        f'<div class="es-banner{variant}" role="status">'
        f"<div><strong>{escape(banner.title)}</strong>{text}</div></div>"
    )


def field_error_html(text: str) -> str:
    """Return the red message the kit puts under a form field."""
    return f'<span class="es-error" role="alert">{escape(text)}</span>'


def small_note_html(text: str) -> str:
    """Return a line of small, muted text."""
    return f'<p class="es-small es-muted es-note">{escape(text)}</p>'


# ---------------------------------------------------------------------------
# Evidence list (mockup evidence.html)
# ---------------------------------------------------------------------------

_SIZE_UNITS: Final = ("KiB", "MiB", "GiB", "TiB")
_ELLIPSIS: Final = chr(0x2026)
# How each coverage value shows in the File index column.
_COVERAGE_HTML: Final[dict[Coverage, str]] = {
    Coverage.COMPLETE: '<span class="es-badge es-badge--ok">Indexed</span>',
    Coverage.INCOMPLETE: '<span class="es-badge es-badge--hold">Coverage incomplete</span>',
    Coverage.OPAQUE: '<span class="es-muted">Not indexed</span>',
}


def format_size(size: int) -> str:
    """Return a byte count in binary units: "1 byte", "512 bytes", "1.5 KiB", "318 MiB"."""
    if size < 1024:
        return "1 byte" if size == 1 else f"{size} bytes"
    value = float(size)
    for unit in _SIZE_UNITS:
        value /= 1024
        if value < 1024 or unit == _SIZE_UNITS[-1]:
            break
    text = f"{value:.1f}" if value < 10 else f"{value:.0f}"
    return f"{text.removesuffix('.0')} {unit}"


def short_hash(sha256: str) -> str:
    """Return the first and last 8 characters of a hash, for a table cell."""
    if len(sha256) <= 16:
        return sha256
    return f"{sha256[:8]}{_ELLIPSIS}{sha256[-8:]}"


def coverage_html(coverage: Coverage) -> str:
    """Return the File index cell for ``coverage``."""
    return _COVERAGE_HTML[coverage]


def matches(item: ItemVersionView, query: str) -> bool:
    """Say whether the search box text appears in the item's name, ID or SHA-256."""
    needle = query.strip().casefold()
    if not needle:
        return True
    return any(needle in field.casefold() for field in (item.file_name, item.item_id, item.sha256))


def evidence_subtitle(count: int, roles: Collection[Role]) -> str:
    """Return the line under the Evidence heading.

    The kit keeps the sentence that seeing an item gives no access to it.
    Only people who can request copies are told how to get one.
    """
    counted = "1 item in this case." if count == 1 else f"{count} items in this case."
    sentence = f"{counted} Seeing an item here doesn't let you open it."
    if set(roles) & REQUEST_ROLES:
        sentence += " Ask for a copy and the team lead decides."
    return sentence


def evidence_table_html(items: Iterable[ItemVersionView]) -> str:
    """Return the evidence table: item, size, SHA-256 at intake and file index.

    The file name is the uploader's claim and is escaped like every other value.
    """
    rows = "".join(
        "<tr>"
        f'<td><span class="es-cell-title">{escape(item.file_name)}</span>'
        f'<span class="es-mono es-muted">{escape(item.item_id)} &middot; '
        f"v{item.version}</span></td>"
        f'<td class="es-num">{escape(format_size(item.size))}</td>'
        f'<td><span class="es-hash" title="{escape(item.sha256)}">'
        f"{escape(short_hash(item.sha256))}</span></td>"
        f"<td>{coverage_html(item.coverage)}</td>"
        "</tr>"
        for item in items
    )
    return (
        '<div class="es-card"><div class="es-table-wrap"><table class="es-table">'
        '<thead><tr><th scope="col">Item</th><th scope="col" class="es-num">Size</th>'
        '<th scope="col">SHA-256 at intake</th><th scope="col">File index</th></tr></thead>'
        f"<tbody>{rows}</tbody></table></div></div>"
    )
