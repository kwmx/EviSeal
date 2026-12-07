"""Streamlit entry point for the eviSeal web frontend.

Run locally with:
    streamlit run src/eviseal/frontend/app.py

This version has sign-in, sign-out, the list of cases assigned to you, the
Evidence list of the open case with a form to ask for a copy or an export, the
Requests screen where team leads approve, refuse and withdraw, and the Exports
screen that builds a signed ZIP from the person's export approvals, the
Custody log with its chain status, checkpoints and the signed log as a file,
Register evidence, where a seizing officer uploads a file and registers it, and
the Evidence item screen with one version's signed intake certificate. The
Evidence screen can be switched to Arabic; the others are English only. An
approved download request gets Download copy on the Requests screen.

The session token lives in this browser tab's server-side Streamlit session
and is sent only to the backend. It is never written into the page, a URL or a
log. Signing out, or the backend refusing the token, clears the whole session.
The browser's upload component (static/uploader.js) gets an upload token
instead, which works only on the upload routes of one case. A working copy is
downloaded by the frontend server and handed to the browser, so the session
token stays here for downloads too (agreed on #19).

Settings:
    EVISEAL_API_URL         backend address the frontend server calls
    EVISEAL_PUBLIC_API_URL  backend address the user's browser calls (uploads)

Look and wording come from the UI kit (AGENTS.md, mockup-pilot). Its stylesheet
and fonts are in static/, and .streamlit/config.toml gives Streamlit the same
colours.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, docs/uploads.md, UI kit mockup-pilot sign-in.html, cases.html,
    evidence.html, evidence-ar.html, item.html, requests.html, export.html, custody-log.html
    and register.html
"""

import os
from collections.abc import Callable
from dataclasses import astuple, dataclass
from typing import Final

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

from eviseal.client.api_client import EvisealClient
from eviseal.contracts.api import (
    ACQUISITION_DETAILS_MAX_LENGTH,
    REQUEST_NOTE_MAX_LENGTH,
    TUS_VERSION,
    UPLOAD_ID_PATTERN,
    UPLOADS_PATH,
    CaseSummary,
    ExportResponse,
    IntakeResponse,
    ItemRequestView,
    ItemVersionView,
    RecipientSummary,
    UserInfo,
)
from eviseal.core import codec, package
from eviseal.core.records import GrantAction, Role
from eviseal.frontend import session, ui
from eviseal.frontend.session import FrontendError
from eviseal.frontend.ui import Banner, Language, Screen

DEFAULT_API_URL = "http://127.0.0.1:8000"

# Keys in st.session_state. The first names where the token is kept; it is not one.
TOKEN: Final = "token"  # noqa: S105
USER: Final = "user"
CASE_ID: Final = "case_id"
SCREEN: Final = "screen"
NOTICE: Final = "notice"
# What the last action did, as a banner title and text, shown once on the next screen drawn.
DONE: Final = "done"
# The language the Evidence screen is shown in, as a Language value.
LANGUAGE: Final = "language"
# A released working copy waiting for the browser to save it, as (case ID,
# approval ID, ReleasedCopy). One at a time; dropped once saved or on leaving Requests.
RELEASED_COPY: Final = "released-copy"
# Bumped after a request is sent, so the request form starts empty again.
FORM_ROUND: Final = "request-form-round"
# The last released export: (case ID, reply, recipient name), shown until dismissed.
EXPORT_RESULT: Final = "export-result"
# Bumped after an export, so the export choices start empty again.
EXPORT_ROUND: Final = "export-round"
# A checkpoint issued from the log screen: (case ID, checkpoint), offered until dismissed.
NEW_CHECKPOINT: Final = "new-checkpoint"

# The upload token for the browser, as (case ID, token). Only this one case.
UPLOAD_TOKEN: Final = "upload-token"  # noqa: S105  A session-state key, not a secret.
# The finished upload waiting to be registered, as (case ID, round, upload ID,
# file name, size). Plain values, so they compare after the script reloads.
UPLOAD_DONE: Final = "upload-done"
# Starts a fresh form, component and upload after each registration.
REGISTER_ROUND: Final = "register-round"
# The item version open on the Evidence item screen, as (case ID, item ID, version).
OPEN_ITEM: Final = "open-item"
# The last registration, as (case ID, IntakeResponse).
REGISTER_RESULT: Final = "register-result"
# Bytes the browser sends in one PATCH, within the backend's default chunk limit.
UPLOAD_CHUNK_BYTES: Final = 8 * 1024 * 1024
SHA256_INPUT_MAX: Final = 80
SIGNED_OUT: Final = "You have signed out."
# A SHA-256 is 64 characters; nothing longer can match.
SEARCH_MAX_LENGTH: Final = 128


@dataclass(frozen=True)
class FinishedUpload:
    """An upload the browser finished, as the component reported it."""

    upload_id: str
    file_name: str
    size: int


UPLOADER: Final = st.components.v2.component(
    "eviseal_uploader",
    js=(ui.STATIC_DIR / "uploader.js").read_text(encoding="utf-8"),
    # The kit's stylesheet is on the page, so the component's buttons and
    # progress bar use it instead of a shadow root of their own.
    isolate_styles=False,
)


def api_url() -> str:
    """Return the backend address the frontend server calls."""
    return os.environ.get("EVISEAL_API_URL", DEFAULT_API_URL)


def public_api_url() -> str:
    """Return the backend address the browser uploads to, without a trailing slash."""
    return os.environ.get("EVISEAL_PUBLIC_API_URL", api_url()).rstrip("/")


def main() -> None:
    """Render the page for the current state of this browser tab."""
    st.set_page_config(
        page_title="eviSeal",
        page_icon=str(ui.STATIC_DIR / "favicon.svg"),
        layout="wide",
    )
    st.html(ui.page_styles())

    token = st.session_state.get(TOKEN)
    if not isinstance(token, str):
        show_sign_in()
        return
    with EvisealClient(api_url(), token=token) as client:
        show_workspace(client)


# ---------------------------------------------------------------------------
# Signed out
# ---------------------------------------------------------------------------


def show_sign_in() -> None:
    """Draw the sign-in screen and sign in when the form is sent."""
    # After sign-out Streamlit keeps the empty sidebar on screen.
    st.html(ui.HIDE_SIDEBAR)
    panel, form_area = st.columns([5, 7], gap="large")
    with panel:
        st.html(ui.sign_in_panel_html())
    with form_area:
        _, middle, _ = st.columns([1, 4, 1])
        with middle:
            sign_in_form()


def sign_in_form() -> None:
    """Draw the form, the notices around it and the backend version."""
    notice = st.session_state.pop(NOTICE, None)
    if isinstance(notice, str):
        st.html(ui.banner_html(Banner("plain", notice)))
    st.html(ui.page_heading_html("Sign in", "Use the account your case administrator gave you."))

    with st.form("sign-in", border=False, enter_to_submit=True):
        username = st.text_input(
            "Username", max_chars=session.MAX_USERNAME_LENGTH, autocomplete="username"
        )
        password = st.text_input(
            "Password",
            type="password",
            max_chars=session.MAX_PASSWORD_LENGTH,
            autocomplete="current-password",
        )
        error_slot = st.empty()
        sent = st.form_submit_button("Sign in", type="primary", width="stretch")
    st.html(
        ui.small_note_html(
            "Forgot your password? Ask your case administrator to reset it. "
            "eviSeal has no self-service reset in the pilot."
        )
    )

    with EvisealClient(api_url()) as client:
        if sent:
            try:
                reply = session.sign_in(client, username, password)
            except FrontendError as exc:
                error_slot.html(ui.field_error_html(exc.message))
            else:
                start_session(reply.token, reply.user)
                st.rerun()
        version = session.backend_version(client)
    if version is None:
        st.html(ui.small_note_html(session.BACKEND_DOWN))
    else:
        st.html(ui.small_note_html(f"Connected to the eviSeal backend, version {version}"))


def start_session(token: str, user: UserInfo) -> None:
    """Keep the new session for this browser tab and start on Cases."""
    st.session_state[TOKEN] = token
    st.session_state[USER] = user
    st.session_state[SCREEN] = Screen.CASES


def end_session(notice: str) -> None:
    """Forget everything about the session and leave ``notice`` for sign-in."""
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.session_state[NOTICE] = notice


# ---------------------------------------------------------------------------
# Signed in
# ---------------------------------------------------------------------------


def show_workspace(client: EvisealClient) -> None:
    """Draw the sidebar and the current screen for a signed-in person."""
    user = st.session_state.get(USER)
    if not isinstance(user, UserInfo):
        end_session(session.SESSION_ENDED)
        st.rerun()
        return

    try:
        cases = session.assigned_cases(client)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        draw_sidebar(client, None, Screen.CASES)
        st.html(ui.top_bar_html(["Cases"], user.display_name))
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button("Try again", icon=":material/refresh:")
        return

    current = current_case(cases)
    screen = current_screen(current)
    if screen != Screen.REQUESTS:
        # A copy nobody saved doesn't stay in the server's memory.
        forget_released_copy()
    draw_sidebar(client, current, screen)
    if current is None or screen == Screen.CASES:
        show_cases(user, cases, current)
    elif screen == Screen.EVIDENCE:
        show_evidence(client, user, current)
    elif screen == Screen.REQUESTS:
        show_requests(client, user, current)
    elif screen == Screen.EXPORTS:
        show_exports(client, user, current)
    elif screen == Screen.REGISTER:
        show_register(client, user, current)
    elif screen == Screen.ITEM:
        show_item(client, user, current)
    else:
        show_custody_log(client, user, current)


def current_case(cases: list[CaseSummary]) -> CaseSummary | None:
    """Return the open case, or None. Drops a case no longer assigned to the person."""
    case_id = st.session_state.get(CASE_ID)
    for case in cases:
        if case.case_id == case_id and ui.can_open_case(case.roles):
            return case
    st.session_state.pop(CASE_ID, None)
    return None


def current_screen(current: CaseSummary | None) -> Screen:
    """Return the screen to show, falling back to Cases if it is not allowed."""
    screen = st.session_state.get(SCREEN)
    allowed = ui.case_pages(current.roles) if current else []
    if isinstance(screen, Screen) and screen in allowed:
        return screen
    st.session_state[SCREEN] = Screen.CASES
    return Screen.CASES


def go_to(screen: Screen) -> None:
    """Button callback: switch to ``screen``."""
    st.session_state[SCREEN] = screen


def open_case(case_id: str, screen: Screen) -> None:
    """Button callback: make ``case_id`` the current case and show ``screen``."""
    st.session_state[CASE_ID] = case_id
    st.session_state[SCREEN] = screen


def draw_sidebar(client: EvisealClient, current: CaseSummary | None, screen: Screen) -> None:
    """Draw the sidebar: Cases, then the current case's entries, then sign out."""
    with st.sidebar:
        st.html(ui.brand_html())
        nav_button(Screen.CASES, screen)
        if current is not None:
            st.html(ui.side_case_html(current.title, current.case_id))
            st.html(ui.nav_label_html("This case"))
            for entry in ui.case_screens(current.roles):
                nav_button(entry, screen)
        st.divider()
        if st.button("Sign out", icon=":material/logout:", type="tertiary", width="stretch"):
            session.sign_out(client)
            end_session(SIGNED_OUT)
            st.rerun()
        st.html(ui.side_foot_html())


def nav_button(entry: Screen, screen: Screen) -> None:
    """Draw one sidebar entry, highlighted when it is the current screen."""
    st.button(
        ui.SCREEN_TITLES[entry],
        key=f"nav-{entry}",
        icon=ui.SCREEN_ICONS[entry],
        type="primary" if entry == screen else "tertiary",
        width="stretch",
        on_click=go_to,
        args=(entry,),
    )


def show_cases(user: UserInfo, cases: list[CaseSummary], current: CaseSummary | None) -> None:
    """Draw the Cases screen (mockup cases.html)."""
    st.html(ui.top_bar_html(["Cases"], user.display_name))
    st.html(
        ui.page_heading_html("Cases", "The cases assigned to you, with the role you hold on each.")
    )
    if not cases:
        st.html(
            ui.banner_html(
                Banner(
                    "plain",
                    "No cases are assigned to you yet.",
                    "Ask your case administrator to assign you to a case.",
                )
            )
        )
        return

    widths = [5, 3, 4]
    # The key gives the container the class st-key-case-list for frontend.css.
    with st.container(border=True, key="case-list", gap="small"):
        head = st.columns(widths)
        for column, label in zip(head, ("Case", "Your role", ""), strict=True):
            column.html(f'<p class="es-eyebrow es-row-head">{label}</p>')
        for case in cases:
            title, roles, action = st.columns(widths, vertical_alignment="center")
            title.html(ui.case_cell_html(case.title, case.case_id))
            roles.html(ui.role_badges_html(case.roles))
            with action:
                case_action(case, current)
    st.html(
        ui.small_note_html(
            "The case you have open is marked Current case, and the sidebar shows its screens."
        )
    )


def case_action(case: CaseSummary, current: CaseSummary | None) -> None:
    """Draw the action cell for one case row."""
    screens = ui.case_screens(case.roles)
    if not screens:
        st.html(ui.small_note_html("Administrators set cases up but have no access to evidence."))
        return
    if current is not None and case.case_id == current.case_id:
        badge, button = st.columns([1, 1], vertical_alignment="center")
        badge.html(ui.current_case_badge_html())
        label = "Go to case"
    else:
        button = st.container()
        label = "Open case"
    button.button(
        label,
        key=f"open-{case.case_id}",
        type="secondary",
        on_click=open_case,
        args=(case.case_id, screens[0]),
    )


def evidence_language() -> Language:
    """Return the language the person chose for the Evidence screen, English by default."""
    chosen = st.session_state.get(LANGUAGE)
    return chosen if isinstance(chosen, Language) else Language.EN


def set_language(lang: Language) -> None:
    """Button callback: show the Evidence screen in ``lang``."""
    st.session_state[LANGUAGE] = lang


def show_evidence(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Evidence screen (mockups evidence.html and evidence-ar.html).

    The keyed container gives Arabic its right-to-left layout in frontend.css,
    and every piece of HTML is marked with the language too.
    """
    lang = evidence_language()
    with st.container(key=f"lang-{lang}"):
        evidence_page(client, user, current, lang)


def evidence_page(
    client: EvisealClient, user: UserInfo, current: CaseSummary, lang: Language
) -> None:
    """Draw the Evidence screen's contents in ``lang``."""
    words = ui.EVIDENCE_WORDS[lang]

    def put(markup: str) -> None:
        st.html(ui.in_language(markup, lang))

    put(
        ui.top_bar_html(
            [words.cases, current.title, words.title], user.display_name, current.roles, lang
        )
    )
    with st.container(horizontal=True, horizontal_alignment="right"):
        st.button(
            words.switch,
            key="switch-language",
            icon=":material/translate:",
            type="tertiary",
            on_click=set_language,
            args=(words.switch_lang,),
        )
    try:
        items = session.case_items(client, current.case_id)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        put(ui.page_heading_html(words.title))
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button(words.try_again, icon=":material/refresh:")
        return

    put(ui.page_heading_html(words.title, ui.evidence_subtitle(len(items), current.roles, lang)))
    if ui.can_register(current.roles):
        st.button(
            words.register,
            key="open-register",
            icon=ui.SCREEN_ICONS[Screen.REGISTER],
            type="primary",
            on_click=go_to,
            args=(Screen.REGISTER,),
        )
    show_done(lang)
    if not items:
        put(ui.banner_html(Banner("plain", words.no_items)))
        return
    query = st.text_input(
        words.search,
        placeholder=words.search_hint,
        max_chars=SEARCH_MAX_LENGTH,
        key=f"evidence-search-{current.case_id}",
    )
    shown = [item for item in items if ui.matches(item, query)]
    if shown:
        put(ui.evidence_table_html(shown, lang))
        item_opener(current.case_id, shown, words)
    else:
        put(ui.banner_html(Banner("plain", words.no_match)))
    put(ui.small_note_html(words.originals_note))
    if set(current.roles) & ui.REQUEST_ROLES:
        request_form(client, items, lang)


def show_done(lang: Language = Language.EN) -> None:
    """Show, once, what the last action did."""
    done = st.session_state.pop(DONE, None)
    if isinstance(done, tuple):
        title, text = done
        st.html(ui.in_language(ui.banner_html(Banner("info", title, text)), lang))


def request_form(
    client: EvisealClient,
    items: list[ItemVersionView],
    lang: Language = Language.EN,
) -> None:
    """Draw the form that asks a team lead for a copy or an export of one item version."""
    words = ui.EVIDENCE_WORDS[lang]
    round_ = st.session_state.get(FORM_ROUND, 0)
    st.html(ui.in_language(ui.section_heading_html(words.request_heading), lang))
    with st.form(f"request-form-{round_}", border=True):
        item = st.selectbox(words.item_version, items, format_func=ui.request_item_label)
        action = st.radio(
            words.what_you_need,
            ui.REQUESTABLE_ACTIONS,
            format_func=words.actions.__getitem__,
            horizontal=True,
        )
        reason = st.text_area(
            words.reason,
            max_chars=REQUEST_NOTE_MAX_LENGTH,
            placeholder=words.reason_hint,
        )
        error_slot = st.empty()
        sent = st.form_submit_button(words.send, key="send-request", type="primary")
    st.html(ui.in_language(ui.small_note_html(words.request_note), lang))
    if not sent or item is None or action is None:
        return
    try:
        session.request_item(client, item, action, reason or "")
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        error_slot.html(ui.field_error_html(exc.message))
        return
    st.session_state[FORM_ROUND] = round_ + 1
    st.session_state[DONE] = (
        words.sent,
        words.sent_text.format(item=ui.request_item_label(item)),
    )
    st.rerun()


def show_requests(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Requests screen (mockup requests.html).

    A team lead sees the requests waiting for a decision, the decided ones and
    their own. An investigator sees only their own.
    """
    st.html(ui.top_bar_html(["Cases", current.title, "Requests"], user.display_name, current.roles))
    st.html(ui.page_heading_html("Requests", ui.REQUESTS_SUBTITLE))
    leader = Role.LEADER in current.roles
    views = ["waiting", "decided", "mine"] if leader else ["mine"]
    try:
        lists = {view: session.case_requests(client, current.case_id, view) for view in views}
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button("Try again", icon=":material/refresh:")
        return
    show_done()
    items = case_item_list(client, current.case_id)
    names = {item.item_id: item.file_name for item in items}
    sizes = {(item.item_id, item.version): item.size for item in items}

    def decide(request: ItemRequestView) -> None:
        decision_buttons(request, user.username, names)

    def withdraw(request: ItemRequestView) -> None:
        withdraw_button(request, names)

    def download(request: ItemRequestView) -> None:
        download_button(client, request, sizes.get((request.item_id, request.version)))

    if not leader:
        request_list(lists["mine"], "mine", user.username, names, download)
        return
    waiting, decided, mine = st.tabs(
        ["Waiting for you", "Decided", "Requests you made"], key="request-tabs"
    )
    with waiting:
        request_list(lists["waiting"], "waiting", user.username, names, decide)
    with decided:
        request_list(lists["decided"], "decided", user.username, names, withdraw)
    with mine:
        request_list(lists["mine"], "mine", user.username, names, download)


def item_names(client: EvisealClient, case_id: str) -> dict[str, str]:
    """Return the file name of each item ID, or nothing if the evidence list fails."""
    return {item.item_id: item.file_name for item in case_item_list(client, case_id)}


def case_item_list(client: EvisealClient, case_id: str) -> list[ItemVersionView]:
    """Return the case's item versions, or nothing if the evidence list fails.

    The names only make the request lists easier to read, so a failure here
    is not reported. Without the sizes a download says why it can't start.
    """
    try:
        return session.case_items(client, case_id)
    except FrontendError:
        return []


def download_button(client: EvisealClient, request: ItemRequestView, size: int | None) -> None:
    """Draw Download copy under an approved download request of the person's own.

    The first click releases the copy, which the backend logs; the page
    never releases anything by being drawn. The copy then waits in memory
    behind Save the copy, which hands it to the browser and forgets it.
    A copy over the cap, or of unknown size, gets no active button.
    """
    approval_id = request.approval_id
    if request.action != GrantAction.DOWNLOAD or request.status != "approved" or not approval_id:
        return
    released = st.session_state.get(RELEASED_COPY)
    if isinstance(released, tuple) and released[:2] == (request.case_id, approval_id):
        copy = released[2]
        st.download_button(
            "Save the copy",
            data=copy.data,
            file_name=ui.working_copy_file_name(request),
            mime="application/octet-stream",
            key=f"save-{request.request_id}",
            icon=":material/download:",
            type="primary",
            on_click=forget_released_copy,
        )
        st.html(ui.small_note_html(ui.COPY_READY))
        return
    blocker = None
    if size is None:
        blocker = ui.COPY_SIZE_UNKNOWN
    elif size > session.DOWNLOAD_MAX_BYTES:
        blocker = ui.COPY_TOO_LARGE
    clicked = st.button(
        "Download copy",
        key=f"download-{request.request_id}",
        icon=":material/download:",
        disabled=blocker is not None,
    )
    if blocker is not None:
        st.html(ui.small_note_html(blocker))
        return
    if not clicked:
        return
    try:
        copy = session.download_copy(client, request, size)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.field_error_html(exc.message))
        return
    st.session_state[RELEASED_COPY] = (request.case_id, approval_id, copy)
    st.rerun()


def forget_released_copy() -> None:
    """Drop the released copy held for the browser, so its bytes leave the server's memory."""
    st.session_state.pop(RELEASED_COPY, None)


EMPTY_LISTS: Final = {
    "waiting": "No requests are waiting for a decision.",
    "decided": "No requests in this case have been decided yet.",
    "mine": "You haven't asked for any copies or exports in this case. Ask from Evidence.",
}


def request_list(
    requests: list[ItemRequestView],
    view: str,
    you: str,
    names: dict[str, str],
    action: Callable[[ItemRequestView], None] | None,
) -> None:
    """Draw one request list as kit table rows.

    The last column holds ``action``'s buttons when one is given, and the
    decision otherwise.
    """
    if not requests:
        st.html(ui.banner_html(Banner("plain", EMPTY_LISTS[view])))
        return
    widths = [3, 3, 2, 4, 4]
    # The key gives the container a class that frontend.css draws row lines for.
    with st.container(border=True, key=f"request-list-{view}", gap="small"):
        head = st.columns(widths)
        labels = ("Requested by", "Item", "Action", "Reason given", "Decision")
        for column, label in zip(head, labels, strict=True):
            column.html(f'<p class="es-eyebrow es-row-head">{label}</p>')
        for request in requests:
            who, item, kind, reason, last = st.columns(widths, vertical_alignment="center")
            who.html(ui.requester_cell_html(request, you))
            item.html(ui.request_item_cell_html(request, names))
            kind.html(ui.action_badge_html(request.action))
            reason.html(ui.text_cell_html(request.reason))
            with last:
                if view != "waiting":
                    st.html(ui.decision_cell_html(request))
                if action is not None:
                    action(request)


def decision_buttons(request: ItemRequestView, you: str, names: dict[str, str]) -> None:
    """Draw Refuse and Approve for a waiting request, or why the person can't decide it."""
    if request.requester == you:
        st.html(ui.small_note_html(ui.OWN_REQUEST))
        return
    refuse, approve = st.columns(2)
    if refuse.button("Refuse", key=f"refuse-{request.request_id}"):
        st.dialog(ui.decision_title(request, approve=False), width="medium", on_dismiss="rerun")(
            refuse_dialog
        )(request)
    if approve.button("Approve", key=f"approve-{request.request_id}", type="primary"):
        st.dialog(ui.decision_title(request, approve=True), width="medium", on_dismiss="rerun")(
            approve_dialog
        )(request, names)


def withdraw_button(request: ItemRequestView, names: dict[str, str]) -> None:
    """Draw Withdraw approval under an approved request."""
    if request.status != "approved":
        return
    if st.button("Withdraw approval", key=f"withdraw-{request.request_id}"):
        st.dialog("Withdraw this approval?", width="medium", on_dismiss="rerun")(withdraw_dialog)(
            request, names
        )


def approve_dialog(request: ItemRequestView, names: dict[str, str]) -> None:
    """Body of the approve dialog: what the grant covers and an optional note."""
    st.html(ui.approve_details_html(request, names))
    note = st.text_input(
        "Note for the log (optional)",
        max_chars=REQUEST_NOTE_MAX_LENGTH,
        key=f"approve-note-{request.request_id}",
    )
    error_slot = st.empty()
    if st.button("Approve and sign", key=f"approve-sign-{request.request_id}", type="primary"):
        decided = decide_in_dialog(request, approve=True, note=note, error_slot=error_slot)
        if decided is not None:
            finish(
                "Request approved.",
                f"You approved the {ui.ACTION_NOUNS[request.action]} for {request.requester}. "
                "The decision is signed into the custody log.",
            )


def refuse_dialog(request: ItemRequestView) -> None:
    """Body of the refuse dialog: the reason the requester will see."""
    st.html(
        ui.small_note_html(
            f"{request.requester} will see that the request was refused and your reason. "
            "Nothing is released."
        )
    )
    reason = st.text_area(
        "Reason", max_chars=REQUEST_NOTE_MAX_LENGTH, key=f"refuse-reason-{request.request_id}"
    )
    error_slot = st.empty()
    if st.button("Refuse request", key=f"refuse-send-{request.request_id}", type="primary"):
        decided = decide_in_dialog(request, approve=False, note=reason, error_slot=error_slot)
        if decided is not None:
            finish(
                "Request refused.",
                f"You refused the request from {request.requester}. Nothing was released.",
            )


def withdraw_dialog(request: ItemRequestView, names: dict[str, str]) -> None:
    """Body of the withdraw dialog: which grant ends, and the reason."""
    st.html(f'<dl class="es-dl">{ui.request_summary_html(request, names)}</dl>')
    st.html(
        ui.small_note_html(
            f"{request.requester} can no longer use this approval, and anything not yet "
            "released stays blocked. They will see your reason."
        )
    )
    reason = st.text_area(
        "Reason", max_chars=REQUEST_NOTE_MAX_LENGTH, key=f"withdraw-reason-{request.request_id}"
    )
    error_slot = st.empty()
    if st.button("Withdraw approval", key=f"withdraw-send-{request.request_id}", type="primary"):
        with dialog_client() as client:
            try:
                session.withdraw_approval(client, request, reason or "")
            except FrontendError as exc:
                show_dialog_error(exc, error_slot)
                return
        finish(
            "Approval withdrawn.",
            f"{request.requester} can no longer use it. The custody log records the withdrawal.",
        )


def decide_in_dialog(
    request: ItemRequestView, *, approve: bool, note: str | None, error_slot: DeltaGenerator
) -> ItemRequestView | None:
    """Send a decision from a dialog. Returns None after showing why it failed."""
    with dialog_client() as client:
        try:
            return session.decide_request(client, request, approve=approve, note=note or "")
        except FrontendError as exc:
            show_dialog_error(exc, error_slot)
            return None


def dialog_client() -> EvisealClient:
    """Open a client for a dialog.

    A dialog's buttons rerun only the dialog, after the page's own client has
    closed, so each dialog action opens its own.
    """
    token = st.session_state.get(TOKEN)
    return EvisealClient(api_url(), token=token if isinstance(token, str) else None)


def show_dialog_error(exc: FrontendError, error_slot: DeltaGenerator) -> None:
    """Show a dialog's error under its field, or go to sign-in if the session ended."""
    if exc.session_ended:
        end_session(exc.message)
        st.rerun()
    error_slot.html(ui.field_error_html(exc.message))


def finish(title: str, text: str) -> None:
    """Close the dialog and redraw the page with what was done shown at the top."""
    st.session_state[DONE] = (title, text)
    st.rerun()


def show_exports(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Exports screen (mockup export.html): choose, check and release one ZIP."""
    st.html(ui.top_bar_html(["Cases", current.title, "Exports"], user.display_name, current.roles))
    st.html(ui.page_heading_html(ui.EXPORT_TITLE, ui.EXPORT_SUBTITLE))
    released = st.session_state.get(EXPORT_RESULT)
    if isinstance(released, tuple) and released[0] == current.case_id:
        show_export_result(released[1], released[2])
        return
    try:
        approvals = session.export_approvals(client, current.case_id)
        recipients = session.case_recipients(client, current.case_id) if approvals else []
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button("Try again", icon=":material/refresh:")
        return
    if not approvals:
        st.html(ui.steps_html(ui.EXPORT_STEPS, 0))
        st.html(ui.banner_html(Banner("plain", ui.NO_EXPORT_APPROVALS)))
        return
    export_form(client, current, approvals, recipients)


def export_form(
    client: EvisealClient,
    current: CaseSummary,
    approvals: list[ItemRequestView],
    recipients: list[RecipientSummary],
) -> None:
    """Draw the item and recipient choices, the release checks and the release button."""
    names = item_names(client, current.case_id)
    round_ = st.session_state.get(EXPORT_ROUND, 0)
    steps = st.empty()
    wide, narrow = st.columns([3, 2], gap="large")
    with wide:
        chosen = st.multiselect(
            "Items in this export",
            approvals,
            format_func=lambda request: ui.export_approval_label(request, names),
            placeholder="Choose items with an export approval",
            key=f"export-items-{current.case_id}-{round_}",
        )
        if chosen:
            st.html(ui.export_items_html(chosen, names))
        if recipients:
            recipient = st.selectbox(
                "Receiving team",
                recipients,
                index=None,
                format_func=lambda option: option.name,
                placeholder="Choose the receiving team",
                key=f"export-recipient-{current.case_id}-{round_}",
            )
        else:
            recipient = None
            st.html(
                ui.banner_html(
                    Banner(
                        "plain",
                        "No receiving team is named for this case yet.",
                        "Ask your case administrator to add one, then come back here.",
                    )
                )
            )
        st.html(ui.small_note_html(ui.FULL_LOG_NOTE))
    full_log = None if recipient is None else recipient.full_log_allowed
    checks = [
        ui.ReleaseCheck("You are allowed to export from this case", None),
        ui.ReleaseCheck("Every item has its own export approval", True if chosen else None),
        ui.ReleaseCheck(
            "The recipient may read the full case log",
            full_log,
            "" if full_log is not False else "Choose another team, or ask your administrator.",
        ),
    ]
    blocker = export_blocker(chosen, recipient)
    steps.html(ui.steps_html(ui.EXPORT_STEPS, 0 if not chosen else 1 if recipient is None else 2))
    with narrow:
        st.html(ui.release_checks_html(checks))
        error_slot = st.empty()
        pressed = st.button(
            "Build and sign the ZIP",
            type="primary",
            disabled=blocker is not None,
            key=f"export-release-{current.case_id}",
        )
        if blocker is not None:
            st.html(ui.small_note_html(blocker))
        st.html(ui.small_note_html(ui.RECHECK_NOTE))
    if not pressed:
        return
    try:
        with st.spinner("Building and signing the ZIP..."):
            result = session.export_items(client, current.case_id, recipient, chosen)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        error_slot.html(ui.banner_html(Banner("plain", exc.message)))
        return
    name = recipient.name if recipient is not None else result.recipient_id
    st.session_state[EXPORT_RESULT] = (current.case_id, result, name)
    st.session_state[EXPORT_ROUND] = round_ + 1
    st.rerun()


def export_blocker(chosen: list[ItemRequestView], recipient: RecipientSummary | None) -> str | None:
    """Return why the release button is disabled, or None if it can be pressed."""
    if not chosen:
        return "Choose at least one item to release."
    if recipient is None:
        return "Choose the receiving team to release."
    if not recipient.full_log_allowed:
        return (
            "This team may not read the full case log, so eviSeal would refuse the export. "
            "Choose another team."
        )
    return None


def show_export_result(result: ExportResponse, recipient: str) -> None:
    """Show a released export once: its IDs, the ZIP hash and the checkpoint to send."""
    st.html(ui.steps_html(ui.EXPORT_STEPS, len(ui.EXPORT_STEPS)))
    st.html(ui.export_result_html(result, recipient))
    st.code(result.zip_sha256, language=None)
    st.html(ui.banner_html(Banner("info", ui.CHECKPOINT_TITLE, ui.CHECKPOINT_TEXT)))
    st.download_button(
        "Download checkpoint file",
        data=codec.canonicalize(result.checkpoint),
        file_name=ui.checkpoint_file_name(result),
        mime="application/json",
        icon=":material/download:",
    )
    st.button(
        "Start another export",
        key="export-again",
        on_click=st.session_state.pop,
        args=(EXPORT_RESULT, None),
    )


def show_custody_log(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Custody log screen (mockup custody-log.html)."""
    st.html(
        ui.top_bar_html(["Cases", current.title, ui.LOG_TITLE], user.display_name, current.roles)
    )
    heading, action = st.columns([4, 1], vertical_alignment="bottom")
    heading.html(ui.page_heading_html(ui.LOG_TITLE, ui.LOG_SUBTITLE))
    try:
        log = session.custody_log(client, current.case_id)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button("Try again", icon=":material/refresh:")
        return
    if Role.LEADER in current.roles:
        checkpoint_button(client, current, action)
    show_new_checkpoint(current.case_id)
    chain, latest = st.columns(2)
    chain.html(ui.chain_card_html(log.chain_check, len(log.entries)))
    latest.html(ui.checkpoint_card_html(log.latest_checkpoint))
    if not log.entries:
        return
    by_action, by_item, by_result = st.columns(3)
    actions = by_action.selectbox(
        "Action", list(ui.LOG_ACTIONS), key=f"log-action-{current.case_id}"
    )
    items = sorted({entry.entry.item_id for entry in log.entries if entry.entry.item_id})
    item = by_item.selectbox("Item", [ui.ALL_ITEMS, *items], key=f"log-item-{current.case_id}")
    results = by_result.selectbox(
        "Result", list(ui.LOG_RESULTS), key=f"log-result-{current.case_id}"
    )
    shown = [
        row
        for row in log.entries
        if row.entry.action in ui.LOG_ACTIONS[actions]
        and row.entry.result in ui.LOG_RESULTS[results]
        and (item == ui.ALL_ITEMS or row.entry.item_id == item)
    ]
    if shown:
        st.html(ui.custody_table_html(shown))
    else:
        st.html(ui.banner_html(Banner("plain", "No entry matches these filters.")))
    st.download_button(
        "Download signed log (JSON)",
        data=package.encode_custody_log([row.entry for row in log.entries]),
        file_name=ui.log_file_name(current.case_id),
        mime="application/jsonl",
        icon=":material/download:",
    )
    st.html(ui.small_note_html(ui.FIRST_ENTRY_NOTE))


def checkpoint_button(client: EvisealClient, current: CaseSummary, slot: DeltaGenerator) -> None:
    """Draw Issue checkpoint for a team lead, and issue one when it is pressed."""
    if not slot.button("Issue checkpoint", key=f"issue-checkpoint-{current.case_id}"):
        return
    try:
        checkpoint = session.issue_checkpoint(client, current.case_id)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        return
    st.session_state[NEW_CHECKPOINT] = (current.case_id, checkpoint)
    st.rerun()


def show_new_checkpoint(case_id: str) -> None:
    """Offer a checkpoint issued on this screen as a file, until it is dismissed."""
    issued = st.session_state.get(NEW_CHECKPOINT)
    if not (isinstance(issued, tuple) and issued[0] == case_id):
        return
    checkpoint = issued[1]
    st.html(
        ui.banner_html(
            Banner(
                "info",
                f"Checkpoint issued at entry {checkpoint.entry_number}.",
                ui.CHECKPOINT_TEXT,
            )
        )
    )
    download, dismiss = st.columns([2, 1])
    download.download_button(
        "Download checkpoint file",
        data=codec.canonicalize(checkpoint),
        file_name=ui.new_checkpoint_file_name(checkpoint),
        mime="application/json",
        icon=":material/download:",
    )
    dismiss.button(
        "Done", key="checkpoint-done", on_click=st.session_state.pop, args=(NEW_CHECKPOINT, None)
    )


# ---------------------------------------------------------------------------
# Register evidence
# ---------------------------------------------------------------------------


def show_register(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw Register evidence (mockup register.html): upload a file, then register it."""
    case_id = current.case_id
    st.html(
        ui.top_bar_html(
            ["Cases", current.title, ui.REGISTER_TITLE], user.display_name, current.roles
        )
    )
    st.html(ui.page_heading_html(ui.REGISTER_TITLE, ui.REGISTER_SUBTITLE))
    registered = st.session_state.get(REGISTER_RESULT)
    if isinstance(registered, tuple) and registered[0] == case_id:
        show_register_result(registered[1])
        return

    round_ = st.session_state.get(REGISTER_ROUND, 0)
    steps = st.empty()
    form, aside = st.columns([3, 2], gap="large")
    with aside:
        st.html(ui.when_you_register_html())
    with form:
        st.text_input("Case", value=f"{current.title} ({case_id})", disabled=True)
        st.caption(ui.CASE_HELP)
        sha_text = st.text_input(
            "SHA-256 you recorded at acquisition (optional)",
            placeholder="64 lowercase hex characters",
            max_chars=SHA256_INPUT_MAX,
            key=f"register-sha-{case_id}-{round_}",
        )
        st.caption(ui.SHA256_HELP)
        blocked = ""
        declared: str | None = None
        try:
            declared = session.declared_sha256(sha_text)
        except FrontendError as exc:
            blocked = exc.message
            st.html(ui.field_error_html(exc.message))
        token = ""
        try:
            token = upload_token_for(client, case_id)
        except FrontendError as exc:
            if exc.session_ended:
                end_session(exc.message)
                st.rerun()
            blocked = blocked or exc.message
        reply = UPLOADER(
            key=f"uploader-{case_id}-{round_}",
            data={
                "apiBase": public_api_url(),
                "uploadsPath": UPLOADS_PATH,
                "tusVersion": TUS_VERSION,
                "token": token,
                "caseId": case_id,
                "sha256": declared or "",
                "chunkBytes": UPLOAD_CHUNK_BYTES,
                "round": round_,
                "blocked": blocked,
            },
            default={"chosen": False},
            on_chosen_change=ignore,
            on_finished_change=ignore,
            on_token_expired_change=forget_upload_token,
            on_cancelled_change=forget_finished_upload,
        )
        finished = take_finished_upload(case_id, round_, reply.get("finished"))
        steps.html(
            ui.steps_html(
                ui.REGISTER_STEPS,
                ui.register_step(chosen=bool(reply.get("chosen")), finished=finished is not None),
            )
        )
        details = st.text_area(
            "Acquisition details",
            placeholder="Device, tool and version, who acquired it, where and when",
            max_chars=ACQUISITION_DETAILS_MAX_LENGTH,
            key=f"register-details-{case_id}-{round_}",
        )
        st.caption(ui.DETAILS_HELP)
        st.caption(ui.INDEX_NOTE)
        register_buttons(client, case_id, finished, details)


def upload_token_for(client: EvisealClient, case_id: str) -> str:
    """Return this case's upload token for the browser, asking for one if there is none."""
    kept = st.session_state.get(UPLOAD_TOKEN)
    if isinstance(kept, tuple) and kept[0] == case_id:
        return str(kept[1])
    token = session.upload_token(client, case_id).token
    st.session_state[UPLOAD_TOKEN] = (case_id, token)
    return token


def forget_upload_token() -> None:
    """Component callback: the backend refused the token, so ask for a new one."""
    st.session_state.pop(UPLOAD_TOKEN, None)


def forget_finished_upload() -> None:
    """Component callback: the officer cancelled the upload, so nothing waits to register."""
    st.session_state.pop(UPLOAD_DONE, None)


def ignore() -> None:
    """Component callback for values read from its result instead."""


def take_finished_upload(case_id: str, round_: int, reported: object) -> FinishedUpload | None:
    """Keep a finished upload the browser reported and return the one for this form.

    The browser's report is checked before use: the upload ID must look like
    one, so nothing else reaches the backend as an ID.
    """
    if isinstance(reported, dict):
        finished = checked_upload(
            reported.get("upload_id"), reported.get("file_name"), reported.get("size")
        )
        if finished is not None:
            st.session_state[UPLOAD_DONE] = (case_id, round_, *astuple(finished))
    kept = st.session_state.get(UPLOAD_DONE)
    if isinstance(kept, tuple) and len(kept) == 5 and kept[:2] == (case_id, round_):
        return checked_upload(*kept[2:])
    return None


def checked_upload(upload_id: object, file_name: object, size: object) -> FinishedUpload | None:
    """Return the upload if every value has the right shape, otherwise None."""
    if (
        isinstance(upload_id, str)
        and UPLOAD_ID_PATTERN.fullmatch(upload_id)
        and isinstance(file_name, str)
        and isinstance(size, int)
        and not isinstance(size, bool)
        and size >= 0
    ):
        return FinishedUpload(upload_id, file_name, size)
    return None


def register_buttons(
    client: EvisealClient, case_id: str, finished: FinishedUpload | None, details: str
) -> None:
    """Draw Register evidence and Back to evidence, with why Register waits."""
    if finished is not None:
        st.html(ui.uploaded_file_html(finished.file_name, finished.size))
    error_slot = st.empty()
    with st.container(horizontal=True, vertical_alignment="center"):
        clicked = st.button(
            ui.REGISTER_TITLE, key="register", type="primary", disabled=finished is None
        )
        st.button("Back to evidence", key="register-back", on_click=go_to, args=(Screen.EVIDENCE,))
        if finished is None:
            st.caption(ui.REGISTER_WAITS)
    if finished is None:
        return
    if not clicked:
        return
    try:
        result = session.register_upload(client, case_id, finished.upload_id, details)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        error_slot.html(ui.banner_html(Banner("plain", exc.message)))
        return
    st.session_state[REGISTER_RESULT] = (case_id, result)
    st.session_state.pop(UPLOAD_DONE, None)
    st.session_state[REGISTER_ROUND] = st.session_state.get(REGISTER_ROUND, 0) + 1
    st.rerun()


def show_register_result(result: IntakeResponse) -> None:
    """Show the registered item, its certificate as a file, and where to go next."""
    st.html(ui.steps_html(ui.REGISTER_STEPS, len(ui.REGISTER_STEPS)))
    st.html(ui.intake_result_html(result))
    st.download_button(
        "Download intake certificate",
        data=codec.canonicalize(result.certificate),
        file_name=ui.certificate_file_name(result),
        mime="application/json",
        icon=":material/download:",
    )
    another, evidence = st.columns(2)
    another.button("Register another", key="register-another", on_click=clear_register_result)
    evidence.button(
        "Go to Evidence",
        key="register-to-evidence",
        on_click=leave_register_result,
    )


def clear_register_result() -> None:
    """Button callback: start a new registration on the same case."""
    st.session_state.pop(REGISTER_RESULT, None)


def leave_register_result() -> None:
    """Button callback: forget the result and open the Evidence list."""
    clear_register_result()
    go_to(Screen.EVIDENCE)


# ---------------------------------------------------------------------------
# Evidence item
# ---------------------------------------------------------------------------


def item_opener(case_id: str, items: list[ItemVersionView], words: ui.EvidenceWords) -> None:
    """Draw the picker that opens one item version on its own screen."""
    with st.container(horizontal=True, vertical_alignment="bottom"):
        chosen = st.selectbox(
            words.open_item,
            items,
            format_func=ui.request_item_label,
            key=f"open-item-choice-{case_id}",
        )
        st.button(
            words.open,
            key="open-item",
            icon=ui.SCREEN_ICONS[Screen.ITEM],
            on_click=open_item,
            args=(case_id, chosen.item_id, chosen.version) if chosen else (case_id, "", 0),
            disabled=chosen is None,
        )


def open_item(case_id: str, item_id: str, version: int) -> None:
    """Button callback: show one item version."""
    st.session_state[OPEN_ITEM] = (case_id, item_id, version)
    st.session_state[SCREEN] = Screen.ITEM


def show_item(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Evidence item screen (mockup item.html): one version and its certificate."""
    opened = st.session_state.get(OPEN_ITEM)
    if not (isinstance(opened, tuple) and len(opened) == 3 and opened[0] == current.case_id):
        go_to(Screen.EVIDENCE)
        st.rerun()
        return
    _case_id, item_id, version = opened
    st.html(
        ui.top_bar_html(
            ["Cases", current.title, "Evidence", item_id], user.display_name, current.roles
        )
    )
    st.button("Back to evidence", key="item-back", on_click=go_to, args=(Screen.EVIDENCE,))
    try:
        detail = session.item_version(client, current.case_id, item_id, version)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        return

    st.html(ui.page_heading_html(detail.item.file_name, ui.item_subtitle(detail.item)))
    # One column: the hashes are long and need the width more than a side panel.
    st.html(ui.certificate_card_html(detail))
    st.download_button(
        "Download certificate (JSON)",
        data=codec.canonicalize(detail.certificate),
        file_name=ui.item_certificate_file_name(detail),
        mime="application/json",
        icon=":material/download:",
    )
    st.html(ui.small_note_html(ui.ITEM_CONTENT_NOTE))
    item_history(client, current.case_id, item_id, version)


def item_history(client: EvisealClient, case_id: str, item_id: str, version: int) -> None:
    """Show this item version's custody entries, with a way to the whole log."""
    try:
        log = session.custody_log(client, case_id)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.banner_html(Banner("plain", exc.message)))
        return
    st.html(ui.item_history_html(log.entries, item_id, version))
    st.button(
        "Full case log",
        key="item-full-log",
        icon=ui.SCREEN_ICONS[Screen.CUSTODY_LOG],
        on_click=go_to,
        args=(Screen.CUSTODY_LOG,),
    )


if __name__ == "__main__":
    main()
