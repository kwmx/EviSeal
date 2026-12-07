"""Streamlit entry point for the eviSeal web frontend.

Run locally with:
    streamlit run src/eviseal/frontend/app.py

This version has sign-in, sign-out, the list of cases assigned to you and the
Evidence list of the open case. Requests, Exports, the custody log and the
upload component (docs/uploads.md) arrive in later parts of issue #19.

The session token lives in this browser tab's server-side Streamlit session
and is sent only to the backend. It is never written into the page, a URL or a
log. Signing out, or the backend refusing the token, clears the whole session.

Settings:
    EVISEAL_API_URL         backend address the frontend server calls
    EVISEAL_PUBLIC_API_URL  backend address the user's browser calls (uploads)

Look and wording come from the UI kit (AGENTS.md, mockup-pilot). Its stylesheet
and fonts are in static/, and .streamlit/config.toml gives Streamlit the same
colours.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, docs/uploads.md, UI kit mockup-pilot sign-in.html and cases.html
"""

import os
from typing import Final

import streamlit as st

from eviseal.client.api_client import EvisealClient
from eviseal.contracts.api import CaseSummary, UserInfo
from eviseal.frontend import session, ui
from eviseal.frontend.session import FrontendError
from eviseal.frontend.ui import Banner, Screen

DEFAULT_API_URL = "http://127.0.0.1:8000"

# Keys in st.session_state. The first names where the token is kept; it is not one.
TOKEN: Final = "token"  # noqa: S105
USER: Final = "user"
CASE_ID: Final = "case_id"
SCREEN: Final = "screen"
NOTICE: Final = "notice"

SIGNED_OUT: Final = "You have signed out."
# A SHA-256 is 64 characters; nothing longer can match.
SEARCH_MAX_LENGTH: Final = 128


def api_url() -> str:
    """Return the backend address the frontend server calls."""
    return os.environ.get("EVISEAL_API_URL", DEFAULT_API_URL)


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
    draw_sidebar(client, current, screen)
    if current is None or screen == Screen.CASES:
        show_cases(user, cases, current)
    elif screen == Screen.EVIDENCE:
        show_evidence(client, user, current)
    else:
        show_case_screen(user, current, screen)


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
    allowed = ui.case_screens(current.roles) if current else []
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


def show_evidence(client: EvisealClient, user: UserInfo, current: CaseSummary) -> None:
    """Draw the Evidence screen (mockup evidence.html): the case's stored items."""
    st.html(ui.top_bar_html(["Cases", current.title, "Evidence"], user.display_name, current.roles))
    try:
        items = session.case_items(client, current.case_id)
    except FrontendError as exc:
        if exc.session_ended:
            end_session(exc.message)
            st.rerun()
        st.html(ui.page_heading_html("Evidence"))
        st.html(ui.banner_html(Banner("plain", exc.message)))
        st.button("Try again", icon=":material/refresh:")
        return

    st.html(ui.page_heading_html("Evidence", ui.evidence_subtitle(len(items), current.roles)))
    if not items:
        st.html(
            ui.banner_html(Banner("plain", "No evidence has been registered in this case yet."))
        )
        return
    query = st.text_input(
        "Search",
        placeholder="Name, item ID or SHA-256",
        max_chars=SEARCH_MAX_LENGTH,
        key=f"evidence-search-{current.case_id}",
    )
    shown = [item for item in items if ui.matches(item, query)]
    if shown:
        st.html(ui.evidence_table_html(shown))
    else:
        st.html(ui.banner_html(Banner("plain", "No item matches your search.")))
    st.html(
        ui.small_note_html(
            "Originals are never changed or handed out. A download gives you a separate "
            "working copy, and the release is written to the custody log."
        )
    )


def show_case_screen(user: UserInfo, current: CaseSummary, screen: Screen) -> None:
    """Draw a case screen that is not built yet, saying when it arrives."""
    title = ui.SCREEN_TITLES[screen]
    st.html(ui.top_bar_html(["Cases", current.title, title], user.display_name, current.roles))
    st.html(ui.page_heading_html(title))
    st.html(
        ui.banner_html(
            Banner(
                "info",
                f"The {title} screen is not built yet.",
                "It arrives in a later update of the pilot.",
            )
        )
    )


if __name__ == "__main__":
    main()
