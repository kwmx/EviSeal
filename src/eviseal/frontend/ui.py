"""HTML pieces and role rules for the Streamlit frontend.

Streamlit draws the inputs and buttons. Everything else on a screen is HTML
built here with the UI kit's ``es-`` classes, so each piece can be tested
without a browser. Every value from the API passes through ``html.escape``
before it enters the markup: case titles and display names are typed by
people, and the kit treats them as untrusted.

Which sidebar entries a person sees follows the kit's role table (AGENTS.md,
"What each role sees in the sidebar"). The backend still checks every request;
hiding an entry only keeps people away from screens they cannot use.

The Evidence screen also comes in Arabic (mockup evidence-ar.html). Its words
are in EVIDENCE_WORDS, one set per language, so another screen can follow the
same pattern later. The other screens are English only for now.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md sections 3 to 5, mockup-pilot sign-in.html, cases.html,
    evidence.html, evidence-ar.html and requests.html
"""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from functools import cache
from html import escape
from pathlib import Path
from typing import Final, Literal

from eviseal.contracts.api import (
    CustodyLogEntry,
    ExportResponse,
    IntakeResponse,
    ItemRequestView,
    ItemVersionDetail,
    ItemVersionView,
)
from eviseal.core.records import (
    Checkpoint,
    Coverage,
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    GrantAction,
    Role,
)
from eviseal.core.results import CheckResult, CheckStatus

ROLE_LABELS: Final[dict[Role, str]] = {
    Role.SEIZING_OFFICER: "Seizing officer",
    Role.INVESTIGATOR: "Investigator",
    Role.LEADER: "Team lead",
    Role.ADMIN: "Administrator",
}


class Language(StrEnum):
    """The languages a translated screen comes in. English is the default."""

    EN = "en"
    AR = "ar"


# Role names in Arabic, in the kit's words where it has them (evidence-ar.html).
_ROLE_LABELS_AR: Final[dict[Role, str]] = {
    Role.SEIZING_OFFICER: "ضابط الضبط",
    Role.INVESTIGATOR: "محقق",
    Role.LEADER: "قائد الفريق",
    Role.ADMIN: "مدير النظام",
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
    # Reached from Evidence, not from the sidebar (mockups register.html, item.html).
    REGISTER = "register"
    ITEM = "item"


SCREEN_TITLES: Final[dict[Screen, str]] = {
    Screen.CASES: "Cases",
    Screen.EVIDENCE: "Evidence",
    Screen.REQUESTS: "Requests",
    Screen.EXPORTS: "Exports",
    Screen.CUSTODY_LOG: "Custody log",
    Screen.REGISTER: "Register evidence",
    Screen.ITEM: "Evidence item",
}

# Material icons for the sidebar buttons, matching the kit's drawings.
SCREEN_ICONS: Final[dict[Screen, str]] = {
    Screen.CASES: ":material/folder:",
    Screen.EVIDENCE: ":material/inventory_2:",
    Screen.REQUESTS: ":material/inbox:",
    Screen.EXPORTS: ":material/upload:",
    Screen.CUSTODY_LOG: ":material/list:",
    Screen.REGISTER: ":material/add:",
    Screen.ITEM: ":material/description:",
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


def role_label(role: Role, lang: Language = Language.EN) -> str:
    """Return the name the kit uses for ``role``."""
    return _ROLE_LABELS_AR[role] if lang == Language.AR else ROLE_LABELS[role]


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


def can_register(roles: Collection[Role]) -> bool:
    """Return True if ``roles`` let a person register evidence on the case."""
    return Role.SEIZING_OFFICER in roles


def case_pages(roles: Collection[Role]) -> list[Screen]:
    """Return every screen inside a case that ``roles`` may open, sidebar or not."""
    pages = case_screens(roles)
    if set(roles) & CASE_WORK_ROLES:
        pages.append(Screen.ITEM)
    if can_register(roles):
        pages.append(Screen.REGISTER)
    return pages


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


def top_bar_html(
    crumbs: Iterable[str],
    display_name: str,
    roles: Iterable[Role] = (),
    lang: Language = Language.EN,
) -> str:
    """Return the header with breadcrumbs and the signed-in person.

    The last crumb is the current page. ``roles`` are the person's roles on
    the current case, shown after their name.
    """
    parts = [escape(crumb) for crumb in crumbs]
    if parts:
        parts[-1] = f"<strong>{parts[-1]}</strong>"
    who = escape(display_name)
    labels = [role_label(role, lang) for role in ordered_roles(roles)]
    if labels:
        comma = "، " if lang == Language.AR else ", "
        who += " &middot; " + escape(comma.join(labels))
    crumbs_label = "مسار التنقل" if lang == Language.AR else "Breadcrumb"
    return (
        '<header class="es-top">'
        f'<nav class="es-crumbs" aria-label="{crumbs_label}">{" / ".join(parts)}</nav>'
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


def section_heading_html(text: str) -> str:
    """Return a section heading under the page's ``<h1>``."""
    return f'<h2 class="es-h2">{escape(text)}</h2>'


def small_note_html(text: str) -> str:
    """Return a line of small, muted text."""
    return f'<p class="es-small es-muted es-note">{escape(text)}</p>'


def in_language(markup: str, lang: Language) -> str:
    """Return ``markup`` marked as Arabic and right-to-left, or unchanged for English.

    The kit mirrors a layout from ``dir="rtl"``, and its ``es-mono`` and
    ``es-hash`` keep hashes, IDs and file names left-to-right inside it.
    """
    if lang == Language.EN:
        return markup
    return f'<div lang="ar" dir="rtl">{markup}</div>'


# ---------------------------------------------------------------------------
# Evidence list (mockups evidence.html and evidence-ar.html)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceWords:
    """Every fixed word on the Evidence screen, in one language.

    Messages that come from session.py, such as a refused list, stay in
    English for now.
    """

    switch: str
    """The button that switches to the other language, written in that language."""
    switch_lang: Language
    cases: str
    title: str
    cannot_open: str
    ask_for_copy: str
    register: str
    search: str
    search_hint: str
    no_items: str
    no_match: str
    try_again: str
    column_item: str
    column_size: str
    column_sha256: str
    column_index: str
    coverage: dict[Coverage, str]
    originals_note: str
    open_item: str
    open: str
    request_heading: str
    item_version: str
    what_you_need: str
    actions: dict[GrantAction, str]
    reason: str
    reason_hint: str
    send: str
    request_note: str
    sent: str
    sent_text: str
    """Formatted with ``item``, the item version as the request form names it."""
    one_byte: str
    bytes: str
    """Formatted with ``count``."""


EVIDENCE_WORDS: Final[dict[Language, EvidenceWords]] = {
    Language.EN: EvidenceWords(
        switch="العربية",
        switch_lang=Language.AR,
        cases="Cases",
        title="Evidence",
        cannot_open="Seeing an item here doesn't let you open it.",
        ask_for_copy="Ask for a copy and the team lead decides.",
        register="Register evidence",
        search="Search",
        search_hint="Name, item ID or SHA-256",
        no_items="No evidence has been registered in this case yet.",
        no_match="No item matches your search.",
        try_again="Try again",
        column_item="Item",
        column_size="Size",
        column_sha256="SHA-256 at intake",
        column_index="File index",
        coverage={
            Coverage.COMPLETE: "Indexed",
            Coverage.INCOMPLETE: "Coverage incomplete",
            Coverage.OPAQUE: "Not indexed",
        },
        originals_note=(
            "Originals are never changed or handed out. A download gives you a separate "
            "working copy, and the release is written to the custody log."
        ),
        open_item="Open an item",
        open="Open",
        request_heading="Request a copy or an export",
        item_version="Item version",
        what_you_need="What you need",
        actions={
            GrantAction.ACCESS: "Open the contents",
            GrantAction.DOWNLOAD: "Download a copy",
            GrantAction.EXPORT: "Export to another team",
        },
        reason="Reason",
        reason_hint="What you will do with it, so the team lead can decide.",
        send="Send request",
        request_note=(
            "A team lead on this case decides. Each request covers one version and one action."
        ),
        sent="Request sent.",
        sent_text=("Your request for {item} is waiting for a team lead. Follow it under Requests."),
        one_byte="1 byte",
        bytes="{count} bytes",
    ),
    Language.AR: EvidenceWords(
        switch="English",
        switch_lang=Language.EN,
        cases="القضايا",
        title="الأدلة",
        cannot_open="ظهور العنصر في القائمة لا يعني أن بإمكانك فتحه.",
        ask_for_copy="اطلب نسخة وسيقرر قائد الفريق.",
        register="تسجيل دليل",
        search="بحث",
        search_hint="الاسم أو رقم العنصر أو SHA-256",
        no_items="لم يُسجَّل أي دليل في هذه القضية بعد.",
        no_match="لا يوجد عنصر يطابق بحثك.",
        try_again="إعادة المحاولة",
        column_item="العنصر",
        column_size="الحجم",
        column_sha256="SHA-256 عند الاستلام",
        column_index="فهرس الملفات",
        coverage={
            Coverage.COMPLETE: "مفهرسة",
            Coverage.INCOMPLETE: "التغطية غير مكتملة",
            Coverage.OPAQUE: "غير مفهرسة",
        },
        originals_note=(
            "الأصول لا تُعدَّل ولا تُسلَّم لأحد. عند التنزيل تحصل على نسخة عمل مستقلة، "
            "ويُقيَّد ذلك في سجل الحيازة."
        ),
        open_item="فتح عنصر",
        open="فتح",
        request_heading="طلب نسخة أو تصدير",
        item_version="نسخة العنصر",
        what_you_need="ما تحتاجه",
        actions={
            GrantAction.ACCESS: "فتح المحتوى",
            GrantAction.DOWNLOAD: "تنزيل نسخة",
            GrantAction.EXPORT: "تصدير إلى فريق آخر",
        },
        reason="السبب",
        reason_hint="ماذا ستفعل بها، ليتمكن قائد الفريق من القرار.",
        send="إرسال الطلب",
        request_note="يقرر قائد فريق في هذه القضية. كل طلب يخص نسخة واحدة وإجراءً واحدًا.",
        sent="أُرسل الطلب.",
        sent_text="طلبك لـ {item} بانتظار قائد الفريق. تابعه في شاشة Requests.",
        one_byte="بايت واحد",
        bytes="{count} بايت",
    ),
}

_SIZE_UNITS: Final = ("KiB", "MiB", "GiB", "TiB")
_ELLIPSIS: Final = chr(0x2026)
_MIDDLE_DOT: Final = chr(0xB7)
# How each coverage value shows in the File index column.
_COVERAGE_CLASS: Final[dict[Coverage, str]] = {
    Coverage.COMPLETE: "es-badge es-badge--ok",
    Coverage.INCOMPLETE: "es-badge es-badge--hold",
    Coverage.OPAQUE: "es-muted",
}


def format_size(size: int, lang: Language = Language.EN) -> str:
    """Return a byte count in binary units: "1 byte", "512 bytes", "1.5 KiB", "318 MiB"."""
    if size < 1024:
        words = EVIDENCE_WORDS[lang]
        return words.one_byte if size == 1 else words.bytes.format(count=size)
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


def coverage_html(coverage: Coverage, lang: Language = Language.EN) -> str:
    """Return the File index cell for ``coverage``."""
    word = EVIDENCE_WORDS[lang].coverage[coverage]
    return f'<span class="{_COVERAGE_CLASS[coverage]}">{escape(word)}</span>'


def matches(item: ItemVersionView, query: str) -> bool:
    """Say whether the search box text appears in the item's name, ID or SHA-256."""
    needle = query.strip().casefold()
    if not needle:
        return True
    return any(needle in field.casefold() for field in (item.file_name, item.item_id, item.sha256))


def item_count(count: int, lang: Language = Language.EN) -> str:
    """Return how many items the case holds, as a sentence.

    Arabic changes the noun with the number: one, two, three to ten, and
    eleven to ninety-nine each take a different form, and so does the same
    count past every hundred.
    """
    if lang == Language.EN:
        return "1 item in this case." if count == 1 else f"{count} items in this case."
    if count == 0:
        return "لا توجد عناصر في هذه القضية."
    if count == 1:
        return "في هذه القضية عنصر واحد."
    if count == 2:
        return "في هذه القضية عنصران."
    tail = count % 100
    if 3 <= tail <= 10:
        noun = "عناصر"
    elif 11 <= tail <= 99:
        noun = "عنصرًا"
    else:
        noun = "عنصر"
    return f"في هذه القضية {count} {noun}."


def evidence_subtitle(count: int, roles: Collection[Role], lang: Language = Language.EN) -> str:
    """Return the line under the Evidence heading.

    The kit keeps the sentence that seeing an item gives no access to it.
    Only people who can request copies are told how to get one.
    """
    words = EVIDENCE_WORDS[lang]
    sentence = f"{item_count(count, lang)} {words.cannot_open}"
    if set(roles) & REQUEST_ROLES:
        sentence += f" {words.ask_for_copy}"
    return sentence


def evidence_table_html(items: Iterable[ItemVersionView], lang: Language = Language.EN) -> str:
    """Return the evidence table: item, size, SHA-256 at intake and file index.

    The file name is the uploader's claim and is escaped like every other value.
    The size takes the direction of its first letter, so "318 MiB" stays
    left-to-right in Arabic and "512 بايت" doesn't.
    """
    words = EVIDENCE_WORDS[lang]
    # Arabic sets the file name in es-mono, as evidence-ar.html does, so it stays
    # left-to-right; frontend.css keeps it at the title's size.
    title = "es-cell-title es-mono" if lang == Language.AR else "es-cell-title"
    rows = "".join(
        "<tr>"
        f'<td><span class="{title}">{escape(item.file_name)}</span>'
        f'<span class="es-mono es-muted">{escape(item.item_id)} &middot; '
        f"v{item.version}</span></td>"
        f'<td class="es-num"><span dir="auto">{escape(format_size(item.size, lang))}</span></td>'
        f'<td><span class="es-hash" title="{escape(item.sha256)}">'
        f"{escape(short_hash(item.sha256))}</span></td>"
        f"<td>{coverage_html(item.coverage, lang)}</td>"
        "</tr>"
        for item in items
    )
    head = "".join(
        f'<th scope="col"{css}>{escape(label)}</th>'
        for label, css in (
            (words.column_item, ""),
            (words.column_size, ' class="es-num"'),
            (words.column_sha256, ""),
            (words.column_index, ""),
        )
    )
    return (
        '<div class="es-card"><div class="es-table-wrap"><table class="es-table">'
        f"<thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div></div>"
    )


# ---------------------------------------------------------------------------
# Requests (mockup requests.html)
# ---------------------------------------------------------------------------

# What a request asks for, in the kit's words. The kit has no word for an access
# request, and nothing in the pilot uses an access grant yet, so the screens
# offer only download and export. An access request made elsewhere still shows.
ACTION_LABELS: Final[dict[GrantAction, str]] = EVIDENCE_WORDS[Language.EN].actions
REQUESTABLE_ACTIONS: Final = (GrantAction.DOWNLOAD, GrantAction.EXPORT)

# The noun in "Approve this download?" and "Refuse this export?".
ACTION_NOUNS: Final[dict[GrantAction, str]] = {
    GrantAction.ACCESS: "access request",
    GrantAction.DOWNLOAD: "download",
    GrantAction.EXPORT: "export",
}

# What an approval allows and what it doesn't, for the approve panel.
ACTION_SCOPE: Final[dict[GrantAction, tuple[str, str]]] = {
    GrantAction.ACCESS: (
        "Opening the contents of this version",
        "Other versions, other items, a download or an export",
    ),
    GrantAction.DOWNLOAD: (
        "One working copy of this version",
        "Other versions, other items, or an export",
    ),
    GrantAction.EXPORT: (
        "Putting this version in an export to another team",
        "Other versions, other items, or a download",
    ),
}

# The kit's status words for a request. It has none for a withdrawn approval;
# export.html calls that "withdrawn", so the badge does too.
_STATUS_HTML: Final[dict[str, str]] = {
    "pending": '<span class="es-badge es-badge--info">Waiting for team lead</span>',
    "approved": '<span class="es-badge es-badge--ok">Approved</span>',
    "refused": '<span class="es-badge es-badge--no">Refused</span>',
    "revoked": '<span class="es-badge es-badge--no">Approval withdrawn</span>',
}

REQUESTS_SUBTITLE: Final = (
    "Each request names one person, one item version and one action. Your decision "
    "applies to exactly that and is signed into the custody log."
)
OWN_REQUEST: Final = "You can't decide your own request. Another team lead has to."
COPY_READY: Final = (
    "Released and written to the custody log. Save it now: the copy is kept here only until you do."
)
COPY_TOO_LARGE: Final = "Over 1 GiB, too large to download through the browser."
COPY_SIZE_UNKNOWN: Final = "The item's size couldn't be read, so the copy can't be released now."


def working_copy_file_name(request: ItemRequestView) -> str:
    """Return the saved copy's name, as the backend names it: "<item ID>-v<version>".

    The uploader's file name is a claim, so it doesn't name the file.
    """
    return f"{request.item_id}-v{request.version}"


def format_time(timestamp: str) -> str:
    """Return a record timestamp as "2026-12-07 09:30 UTC", or as given if it doesn't parse."""
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        return timestamp
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def action_badge_html(action: GrantAction) -> str:
    """Return the Action cell: what the request asks for."""
    return f'<span class="es-badge es-badge--plain">{escape(ACTION_LABELS[action])}</span>'


def request_status_html(status: str) -> str:
    """Return the badge for a request's status.

    A status this screen doesn't know yet shows as a plain badge with the
    word itself, so a newer backend never puts a stack trace on screen.
    """
    known = _STATUS_HTML.get(status)
    if known is not None:
        return known
    return f'<span class="es-badge es-badge--plain">{escape(status)}</span>'


def request_item_label(item: ItemVersionView) -> str:
    """Return how an item version reads in the request form's list."""
    return f"{item.file_name} ({item.item_id}, v{item.version})"


def requester_cell_html(request: ItemRequestView, you: str) -> str:
    """Return the Requested by cell: who asked, and when."""
    name = f"{request.requester} (you)" if request.requester == you else request.requester
    return (
        f'<span class="es-cell-title">{escape(name)}</span>'
        f'<span class="es-small es-muted">{escape(format_time(request.requested_at))}</span>'
    )


def request_item_cell_html(request: ItemRequestView, names: dict[str, str]) -> str:
    """Return the Item cell: the file name if the evidence list has it, then ID and version."""
    name = names.get(request.item_id, request.item_id)
    return (
        f'<span class="es-cell-title">{escape(name)}</span>'
        f'<span class="es-mono es-muted">{escape(request.item_id)} &middot; '
        f"v{request.version}</span>"
    )


def text_cell_html(text: str | None) -> str:
    """Return a cell of free text, such as a reason, or a muted dash if there is none."""
    if not text:
        return '<span class="es-small es-muted">None given</span>'
    return f'<p class="es-small es-cell-text">{escape(text)}</p>'


def decision_cell_html(request: ItemRequestView) -> str:
    """Return the decision of a decided request: status, who decided and when, and the note."""
    parts = [request_status_html(request.status)]
    if request.decided_by and request.decided_at:
        verb = "Refused" if request.status == "refused" else "Approved"
        parts.append(
            f'<span class="es-small es-muted">{verb} by {escape(request.decided_by)}, '
            f"{escape(format_time(request.decided_at))}</span>"
        )
    if request.decision_note:
        parts.append(f'<p class="es-small es-cell-text">{escape(request.decision_note)}</p>')
    if request.status == "revoked" and request.revoked_by and request.revoked_at:
        parts.append(
            f'<span class="es-small es-muted">Withdrawn by {escape(request.revoked_by)}, '
            f"{escape(format_time(request.revoked_at))}</span>"
        )
        if request.revocation_reason:
            parts.append(
                f'<p class="es-small es-cell-text">{escape(request.revocation_reason)}</p>'
            )
    return f'<div class="es-cell-stack">{"".join(parts)}</div>'


def request_summary_html(request: ItemRequestView, names: dict[str, str]) -> str:
    """Return the For and Item lines the decision panels start with."""
    name = names.get(request.item_id, request.item_id)
    return (
        f"<dt>For</dt><dd>{escape(request.requester)}</dd>"
        f"<dt>Item</dt><dd>{escape(name)} "
        f'<span class="es-mono es-muted">{escape(request.item_id)} &middot; '
        f"v{request.version}</span></dd>"
    )


def approve_details_html(request: ItemRequestView, names: dict[str, str]) -> str:
    """Return what an approval covers, as the kit's approve dialog lists it."""
    allows, excludes = ACTION_SCOPE[request.action]
    return (
        f'<dl class="es-dl">{request_summary_html(request, names)}'
        f"<dt>Allows</dt><dd>{escape(allows)}</dd>"
        f"<dt>Doesn't allow</dt><dd>{escape(excludes)}</dd></dl>"
    )


def decision_title(request: ItemRequestView, *, approve: bool) -> str:
    """Return the heading of a decision panel: "Approve this download?"."""
    verb = "Approve" if approve else "Refuse"
    return f"{verb} this {ACTION_NOUNS[request.action]}?"


# ---------------------------------------------------------------------------
# Exports (mockup export.html)
# ---------------------------------------------------------------------------

EXPORT_TITLE: Final = "Export to another team"
EXPORT_SUBTITLE: Final = (
    "A formal export builds one signed ZIP for a named recipient. The receiving team "
    "checks it on their own computer with the eviSeal command-line tool and decides "
    "whether to accept it."
)
EXPORT_STEPS: Final = ("Choose items", "Name the recipient", "Review checks", "Release")
NO_EXPORT_APPROVALS: Final = (
    "You have no export approvals in this case. Ask a team lead for one from Evidence, "
    "and once it is approved the item appears here."
)
FULL_LOG_NOTE: Final = (
    "The ZIP includes the full custody log for this case, which may describe items you are "
    "not exporting. The recipient must be allowed to read all of it."
)
RECHECK_NOTE: Final = (
    "The checks run again at the moment of release, so an approval that is withdrawn in "
    "between still blocks the export."
)
CHECKPOINT_TITLE: Final = "Send the checkpoint separately"
CHECKPOINT_TEXT: Final = (
    "The signed case checkpoint must reach the recipient by a different route from the ZIP. "
    "Without it their check ends in Hold."
)

# A release check's state: True passed, False failed, None checked at release.
_CHECK_BADGES: Final[dict[bool | None, str]] = {
    True: '<span class="es-badge es-badge--ok">Passed</span>',
    False: '<span class="es-badge es-badge--no">Failed</span>',
    None: '<span class="es-badge">At release</span>',
}


@dataclass(frozen=True)
class ReleaseCheck:
    """One line of the Release checks list."""

    label: str
    passed: bool | None
    note: str = ""


def steps_html(steps: Iterable[str], current: int) -> str:
    """Return the kit's progress steps, with steps before ``current`` marked done."""
    rows = []
    for index, step in enumerate(steps):
        if index < current:
            rows.append(f'<li class="is-done">{escape(step)}</li>')
        elif index == current:
            rows.append(f'<li aria-current="step">{escape(step)}</li>')
        else:
            rows.append(f"<li>{escape(step)}</li>")
    return f'<ol class="es-steps" aria-label="Progress">{"".join(rows)}</ol>'


def export_approval_label(request: ItemRequestView, names: dict[str, str]) -> str:
    """Return how an approved export reads in the item picker."""
    name = names.get(request.item_id, request.item_id)
    return f"{name} ({request.item_id}, v{request.version})"


def export_items_html(approvals: Iterable[ItemRequestView], names: dict[str, str]) -> str:
    """Return the Items in this export table: each item and who approved its export."""
    rows = []
    for request in approvals:
        name = names.get(request.item_id, request.item_id)
        approver = f"Approved by {request.decided_by}" if request.decided_by else "Approved"
        rows.append(
            "<tr>"
            f'<td><span class="es-cell-title">{escape(name)}</span>'
            f'<span class="es-mono es-muted">{escape(request.item_id)} '
            f"{_MIDDLE_DOT} v{request.version}</span></td>"
            f'<td><span class="es-badge es-badge--ok">{escape(approver)}</span></td>'
            "</tr>"
        )
    return (
        '<div class="es-table-wrap"><table class="es-table">'
        '<thead><tr><th scope="col">Item</th><th scope="col">Export approval</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def release_checks_html(checks: Iterable[ReleaseCheck]) -> str:
    """Return the Release checks card, with a count of failed checks in its header."""
    checks = list(checks)
    failed = sum(1 for check in checks if check.passed is False)
    summary = (
        f'<span class="es-badge es-badge--no">{failed} of {len(checks)} failed</span>'
        if failed
        else ""
    )
    rows = "".join(
        f"<li><span>{escape(check.label)}"
        + (f'<br><span class="es-small es-muted">{escape(check.note)}</span>' if check.note else "")
        + f"</span>{_CHECK_BADGES[check.passed]}</li>"
        for check in checks
    )
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">Release checks</h2>'
        f'{summary}</div><div class="es-card-b"><ul class="es-checklist">{rows}</ul></div>'
        "</section>"
    )


def export_result_html(result: ExportResponse, recipient: str) -> str:
    """Return the After release card: what was built, where it went and the log entry."""
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">After release</h2>'
        '<span class="es-badge es-badge--ok">Released</span></div>'
        '<div class="es-card-b"><dl class="es-dl">'
        f'<dt>Transfer ID</dt><dd><span class="es-mono">{escape(result.transfer_id)}</span></dd>'
        f"<dt>Recipient</dt><dd>{escape(recipient)}</dd>"
        f'<dt>ZIP SHA-256</dt><dd><span class="es-hash">{escape(result.zip_sha256)}</span></dd>'
        f"<dt>ZIP size</dt><dd>{escape(format_size(result.zip_length))}, "
        f"{result.member_count} files</dd>"
        f"<dt>Custody log frozen at</dt><dd>Entry {result.export_entry}</dd>"
        f'<dt>Handoff folder</dt><dd><span class="es-mono">'
        f"{escape(result.handoff_location)}</span></dd>"
        "</dl></div></section>"
    )


def checkpoint_file_name(result: ExportResponse) -> str:
    """Return the download name of an export's checkpoint file."""
    return f"checkpoint-{result.case_id}-{result.transfer_id}.json"


# ---------------------------------------------------------------------------
# Custody log (mockup custody-log.html)
# ---------------------------------------------------------------------------

LOG_TITLE: Final = "Custody log"
LOG_SUBTITLE: Final = (
    "Every action on this case, in order. Each entry is signed and carries the hash of the "
    "entry before it, so a removed or edited entry breaks the chain."
)
FIRST_ENTRY_NOTE: Final = "The first entry links to 64 zeros because nothing comes before it."
LOG_ACTIONS: Final[dict[str, frozenset[CustodyAction]]] = {
    "All actions": frozenset(CustodyAction),
    "Intake": frozenset({CustodyAction.INTAKE, CustodyAction.INDEX}),
    "Request": frozenset({CustodyAction.REQUEST}),
    "Approval or refusal": frozenset({CustodyAction.APPROVE, CustodyAction.REFUSE}),
    "Release": frozenset({CustodyAction.RELEASE_COPY}),
    "Export": frozenset({CustodyAction.EXPORT}),
}
LOG_RESULTS: Final[dict[str, frozenset[CustodyResult]]] = {
    "Any result": frozenset(CustodyResult),
    "Done": frozenset({CustodyResult.SUCCESS}),
    "Refused": frozenset({CustodyResult.DENIED}),
    "Failed": frozenset({CustodyResult.FAILED}),
}
ALL_ITEMS: Final = "All items"

_RESULT_HTML: Final[dict[CustodyResult, str]] = {
    CustodyResult.SUCCESS: '<span class="es-badge es-badge--ok">Done</span>',
    CustodyResult.DENIED: '<span class="es-badge es-badge--no">Refused</span>',
    CustodyResult.FAILED: '<span class="es-badge es-badge--no">Failed</span>',
}
# What a grant action reads as after a verb: "Asked for a download".
_GRANT_OBJECTS: Final[dict[str, str]] = {
    GrantAction.ACCESS: "access to the contents",
    GrantAction.DOWNLOAD: "a download",
    GrantAction.EXPORT: "an export",
}
# Detail keys the backend writes (approval.REQUESTED_ACTION_DETAIL and the
# services' own constants); the frontend cannot import server code.
_ACTION_DETAIL: Final = "permitted_action"
_APPROVAL_DETAIL: Final = "approval_id"
_RECIPIENT_DETAIL: Final = "recipient"
_COVERAGE_DETAIL: Final = "coverage"


def custody_event_text(entry: CustodyEntry) -> str:
    """Return what happened in one entry, as the log's What happened column says it."""
    done = entry.result == CustodyResult.SUCCESS
    granted = _GRANT_OBJECTS.get(str(entry.details.get(_ACTION_DETAIL)), "a copy")
    action = entry.action
    if action == CustodyAction.INTAKE:
        return (
            "Registered evidence and received an intake certificate"
            if done
            else "Tried to register evidence"
        )
    if action == CustodyAction.INDEX:
        coverage = entry.details.get(_COVERAGE_DETAIL)
        return (
            f"Indexed the files in the image, coverage {coverage}"
            if coverage
            else "Indexed the files in the image"
        )
    if action == CustodyAction.REQUEST:
        return f"Asked for {granted}" if done else f"Tried to ask for {granted}"
    if action == CustodyAction.APPROVE:
        return f"Approved {granted}" if done else f"Tried to approve {granted}"
    if action == CustodyAction.REFUSE and _APPROVAL_DETAIL in entry.details:
        return f"Withdrew the approval of {granted}" if done else "Tried to withdraw an approval"
    if action == CustodyAction.REFUSE:
        return f"Refused {granted}" if done else f"Tried to refuse {granted}"
    if action == CustodyAction.RELEASE_COPY:
        return "Released a working copy" if done else "Tried to download a working copy"
    if action == CustodyAction.EXPORT:
        recipient = entry.details.get(_RECIPIENT_DETAIL)
        if not done:
            return "Tried to export"
        return f"Exported to {recipient}" if recipient else "Exported a signed ZIP"
    # An action added after this screen was written is named as recorded,
    # never shown as something it is not.
    return f"Recorded the action {action.value}"


def item_label(entry: CustodyEntry) -> str:
    """Return the item an entry is about, as "item-... v1", or "" for a case-wide entry."""
    if entry.item_id is None:
        return ""
    return entry.item_id if entry.version is None else f"{entry.item_id} v{entry.version}"


def custody_table_html(rows: Iterable[CustodyLogEntry]) -> str:
    """Return the log table, newest entry first, every value escaped."""
    body = []
    for row in sorted(rows, key=lambda row: row.entry.entry_number, reverse=True):
        entry = row.entry
        item = item_label(entry).replace(" v", f" {_MIDDLE_DOT} v")
        body.append(
            "<tr>"
            f'<td class="es-num es-mono">{entry.entry_number}</td>'
            f"<td>{escape(format_time(entry.time))}</td>"
            f"<td>{escape(entry.actor)}</td>"
            f"<td>{escape(custody_event_text(entry))}</td>"
            f'<td><span class="es-mono">{escape(item)}</span></td>'
            f"<td>{_RESULT_HTML[entry.result]}</td>"
            f'<td><span class="es-hash" title="{escape(row.entry_hash)}">'
            f"{escape(short_hash(row.entry_hash))}</span></td>"
            "</tr>"
        )
    return (
        '<div class="es-card"><div class="es-table-wrap"><table class="es-table"><thead><tr>'
        '<th scope="col" class="es-num">Entry</th><th scope="col">Time (UTC)</th>'
        '<th scope="col">Who</th><th scope="col">What happened</th><th scope="col">Item</th>'
        '<th scope="col">Result</th><th scope="col">Entry hash</th></tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table></div></div>"
    )


def chain_card_html(check: CheckResult | None, count: int) -> str:
    """Return the Chain card: the backend's check of the whole log."""
    if check is None:
        status, text = "", "The log has no entries yet."
    elif check.status == CheckStatus.VERIFIED:
        status = '<span class="es-badge es-badge--ok">Verified</span>'
        text = f"Entries 1 to {count} link correctly" if count > 1 else "Entry 1 is signed"
    elif check.status == CheckStatus.FAILED:
        status = '<span class="es-badge es-badge--no">Failed</span>'
        text = "An entry is missing, changed or unsigned. Tell your case administrator."
    else:
        status = '<span class="es-badge">Inconclusive</span>'
        text = "eviSeal could not check every entry."
    return (
        '<div class="es-card"><div class="es-card-b es-stack">'
        '<span class="es-small es-muted">Chain</span>'
        f'<div class="es-row">{status}<span>{escape(text)}</span></div></div></div>'
    )


def checkpoint_card_html(checkpoint: Checkpoint | None) -> str:
    """Return the Latest checkpoint card."""
    if checkpoint is None:
        inner = "<span>No checkpoint has been issued for this case yet.</span>"
    else:
        inner = (
            f"<span>Entry {checkpoint.entry_number}, issued "
            f"{escape(format_time(checkpoint.issue_time))}</span>"
            f'<span class="es-hash">{escape(checkpoint.entry_hash)}</span>'
        )
    return (
        '<div class="es-card"><div class="es-card-b es-stack">'
        '<span class="es-small es-muted">Latest checkpoint</span>'
        f'<div class="es-row">{inner}</div></div></div>'
    )


def log_file_name(case_id: str) -> str:
    """Return the download name of a case's signed log."""
    return f"custody-log-{case_id}.jsonl"


def new_checkpoint_file_name(checkpoint: Checkpoint) -> str:
    """Return the download name of a checkpoint issued from the log screen."""
    return f"checkpoint-{checkpoint.case_id}-entry-{checkpoint.entry_number}.json"


# ---------------------------------------------------------------------------
# Register evidence (mockup register.html)
# ---------------------------------------------------------------------------

REGISTER_TITLE: Final = "Register evidence"
REGISTER_SUBTITLE: Final = (
    "Upload the file or disk image exactly as you acquired it. eviSeal stores it unchanged, "
    "hashes every byte and signs an intake certificate."
)
REGISTER_STEPS: Final = ("Choose the file", "Upload", "Check and register")
SHA256_HELP: Final = (
    "Enter it before you choose the file, because it is sent with the upload. eviSeal always "
    "computes its own hash. If yours is different, the item is not registered and the refusal "
    "is logged."
)
DETAILS_HELP: Final = "Recorded as your statement. eviSeal doesn't check these details."
INDEX_NOTE: Final = (
    "A raw ext4 image is indexed on registration: eviSeal lists each file's path, size and "
    "hash without mounting it. If indexing fails, the original is still kept and the gap is "
    "recorded."
)
REGISTER_WAITS: Final = "You can register once the upload finishes."
CASE_HELP: Final = "You can register evidence only for cases you opened as seizing officer."
_WHEN_YOU_REGISTER: Final = (
    ("The original is stored read-only", "Nobody edits or downloads it. People work on copies."),
    (
        "Every byte is hashed and storage is checked",
        "The certificate is signed only after the stored file reads back correctly.",
    ),
    (
        "The intake certificate is signed",
        "It records the case, item, version, size, hash, time and your name.",
    ),
    (
        "The custody log gets its first entry for this item",
        "Once the case is assigned, the team sees the item in its case list.",
    ),
)


def register_step(*, chosen: bool, finished: bool) -> int:
    """Return which of REGISTER_STEPS the screen is on."""
    if finished:
        return 2
    return 1 if chosen else 0


def when_you_register_html() -> str:
    """Return the When you register card: what intake does with the file."""
    rows = "".join(
        f'<li><span class="es-seq">{number}</span><div><p><strong>{escape(title)}</strong></p>'
        f'<p class="es-small es-muted">{escape(text)}</p></div></li>'
        for number, (title, text) in enumerate(_WHEN_YOU_REGISTER, start=1)
    )
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">When you register'
        f'</h2></div><div class="es-card-b"><ol class="es-timeline">{rows}</ol></div></section>'
    )


def uploaded_file_html(file_name: str, size: int) -> str:
    """Return the line naming the finished upload above the Register button."""
    return (
        f'<p class="es-small"><strong>{escape(file_name)}</strong> '
        f'<span class="es-muted">{escape(format_size(size))} uploaded</span></p>'
    )


def intake_result_html(result: IntakeResponse) -> str:
    """Return the Registered card: the new item and what its certificate binds."""
    item = result.item
    certificate = result.certificate
    rows = [
        f'<dt>Item</dt><dd><span class="es-mono">{escape(item.item_id)}</span>, '
        f"version {item.version}</dd>",
        f"<dt>File</dt><dd>{escape(item.file_name)}</dd>",
        f"<dt>Size</dt><dd>{escape(format_size(item.size))}</dd>",
        f'<dt>SHA-256</dt><dd><span class="es-hash">{escape(item.sha256)}</span></dd>',
        f"<dt>Registered</dt><dd>{escape(format_time(certificate.intake_time))}</dd>",
        f"<dt>Coverage</dt><dd>{coverage_html(certificate.coverage)}</dd>",
    ]
    if certificate.leaf_count is not None:
        rows.append(f"<dt>Files indexed</dt><dd>{certificate.leaf_count}</dd>")
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">Registered</h2>'
        '<span class="es-badge es-badge--ok">Done</span></div>'
        f'<div class="es-card-b"><dl class="es-dl">{"".join(rows)}</dl></div></section>'
    )


def certificate_file_name(result: IntakeResponse) -> str:
    """Return the download name of an intake certificate."""
    item = result.item
    return f"intake-certificate-{item.case_id}-{item.item_id}-v{item.version}.json"


# ---------------------------------------------------------------------------
# Evidence item (mockup item.html)
# ---------------------------------------------------------------------------

ITEM_CONTENT_NOTE: Final = (
    "This page shows what intake measured and signed. It gives no access to the content: a "
    "copy needs an approved request, and the original is never handed out."
)
NO_ITEM_HISTORY: Final = "The custody log has no entries for this item version yet."


def item_subtitle(item: ItemVersionView) -> str:
    """Return the line under the item's name: its ID and version."""
    return f"{item.item_id} {_MIDDLE_DOT} version {item.version}"


def certificate_card_html(detail: ItemVersionDetail) -> str:
    """Return the Intake certificate card: every value the certificate binds.

    The backend checks the system signature before it sends a certificate and
    refuses one that fails, so a certificate that reached this screen carries
    the kit's Signature valid badge.
    """
    item = detail.item
    certificate = detail.certificate
    size = f"{certificate.size:,} bytes ({format_size(certificate.size)})"
    rows = [
        f"<dt>File name as supplied</dt><dd>{escape(certificate.file_name)}</dd>",
        f"<dt>Size</dt><dd>{escape(size)}</dd>",
        f'<dt>SHA-256, whole file</dt><dd><span class="es-hash">'
        f"{escape(certificate.sha256)}</span></dd>",
        f"<dt>Registered</dt><dd>{escape(format_time(certificate.intake_time))}</dd>",
        f"<dt>Seizing officer</dt><dd>{escape(certificate.officer)}</dd>",
        f"<dt>Coverage</dt><dd>{coverage_html(certificate.coverage)}</dd>",
    ]
    if certificate.profile is not None:
        rows.append(
            f'<dt>Profile</dt><dd><span class="es-mono">{escape(certificate.profile)}</span></dd>'
        )
    if certificate.leaf_count is not None:
        rows.append(f"<dt>Files listed</dt><dd>{certificate.leaf_count:,}</dd>")
    if certificate.merkle_root is not None:
        rows.append(
            f'<dt>Merkle root of file list</dt><dd><span class="es-hash">'
            f"{escape(certificate.merkle_root)}</span></dd>"
        )
    if item.acquisition_details:
        rows.append(f"<dt>Acquisition details</dt><dd>{escape(item.acquisition_details)}</dd>")
    rows.append(
        f'<dt>Signed with</dt><dd>System key <span class="es-mono">'
        f"{escape(certificate.signer_key_id or '')}</span></dd>"
    )
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">Intake certificate'
        '</h2><span class="es-badge es-badge--ok" title="Checked by the eviSeal server">'
        'Signature valid</span></div><div class="es-card-b">'
        f'<dl class="es-dl">{"".join(rows)}</dl></div></section>'
    )


def item_history_html(rows: Iterable[CustodyLogEntry], item_id: str, version: int) -> str:
    """Return the Custody history card: this item version's log entries, oldest first."""
    items = [
        row.entry for row in rows if row.entry.item_id == item_id and row.entry.version == version
    ]
    if not items:
        body = f'<p class="es-small es-muted">{escape(NO_ITEM_HISTORY)}</p>'
    else:
        body = (
            '<ol class="es-timeline">'
            + "".join(
                f'<li><span class="es-seq">{entry.entry_number}</span><div>'
                f"<p><strong>{escape(custody_event_text(entry))}</strong></p>"
                f'<p class="es-small es-muted">{escape(entry.actor)} {_MIDDLE_DOT} '
                f"{escape(format_time(entry.time))}</p></div></li>"
                for entry in items
            )
            + "</ol>"
        )
    return (
        '<section class="es-card"><div class="es-card-h"><h2 class="es-h2">Custody history'
        f'</h2></div><div class="es-card-b">{body}</div></section>'
    )


def item_certificate_file_name(detail: ItemVersionDetail) -> str:
    """Return the download name of an item version's intake certificate."""
    item = detail.item
    return f"intake-certificate-{item.case_id}-{item.item_id}-v{item.version}.json"
