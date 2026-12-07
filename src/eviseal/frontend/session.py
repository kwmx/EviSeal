"""Sign-in, sign-out and the case list, as the frontend asks the backend for them.

These functions call ``eviseal.client`` and turn its errors into the sentences
the screens show. They never import Streamlit, so tests drive them with a mock
transport.

None of the messages repeats what the backend or the network said, because a
raw error can carry the backend's internal address or a stack frame. Each
message tells the person what they can do next.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md section 5 (Wording), docs/security.md
"""

from contextlib import suppress
from typing import Final

from eviseal.client.api_client import ApiError, BackendUnavailableError, EvisealClient
from eviseal.contracts.api import CaseSummary, ItemVersionView, SessionResponse
from eviseal.core.errors import EvisealError

# The sign-in request refuses longer values (contracts.api.LoginRequest), so the
# form stops people typing more.
MAX_USERNAME_LENGTH: Final = 128
MAX_PASSWORD_LENGTH: Final = 256

MISSING_CREDENTIALS: Final = "Enter your username and password."
WRONG_CREDENTIALS: Final = "That username and password don't match. Check both and try again."
SIGN_IN_FAILED: Final = (
    "eviSeal could not sign you in. Try again, and if it keeps happening, "
    "tell your case administrator."
)
BACKEND_DOWN: Final = (
    "eviSeal cannot reach its server right now. Try again in a minute, and if it "
    "keeps happening, tell your case administrator."
)
SESSION_ENDED: Final = "Your session has ended. Sign in again to carry on."
CASES_FAILED: Final = (
    "eviSeal could not load your cases. Try again, and if it keeps happening, "
    "tell your case administrator."
)
ITEMS_REFUSED: Final = (
    "You no longer have access to this case's evidence list. Open Cases to see the "
    "cases assigned to you."
)
ITEMS_FAILED: Final = (
    "eviSeal could not load this case's evidence. Try again, and if it keeps happening, "
    "tell your case administrator."
)


class FrontendError(Exception):
    """A problem to show on screen, with the sentence to show.

    Attributes:
        message: Text safe to show the person. It holds no API or network detail.
        session_ended: True if the person has to sign in again.
    """

    def __init__(self, message: str, *, session_ended: bool = False) -> None:
        """Keep the message and whether the session is over."""
        super().__init__(message)
        self.message = message
        self.session_ended = session_ended


def sign_in(client: EvisealClient, username: str, password: str) -> SessionResponse:
    """Sign in and return the new session.

    The username is trimmed of surrounding spaces; the password is sent as
    typed. ``client`` uses the new session for later requests.

    Raises:
        FrontendError: If a field is empty or too long, the backend refuses
            the details or the backend cannot be reached.
    """
    username = username.strip()
    if not username or not password:
        raise FrontendError(MISSING_CREDENTIALS)
    if len(username) > MAX_USERNAME_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        # The backend would refuse these anyway; this keeps them off the wire.
        raise FrontendError(WRONG_CREDENTIALS)
    try:
        return client.login(username, password)
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(WRONG_CREDENTIALS) from exc
        raise FrontendError(SIGN_IN_FAILED) from exc


def sign_out(client: EvisealClient) -> None:
    """End the session on the backend, if it can still be reached.

    The frontend forgets the token whatever happens here, so a failure is
    not reported: the session expires on the backend by itself.
    """
    with suppress(EvisealError):
        client.logout()


def assigned_cases(client: EvisealClient) -> list[CaseSummary]:
    """Return the cases assigned to the signed-in person, sorted by title then ID.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded.
    """
    try:
        cases = client.cases()
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(SESSION_ENDED, session_ended=True) from exc
        raise FrontendError(CASES_FAILED) from exc
    return sorted(cases, key=lambda case: (case.title.casefold(), case.case_id))


def case_items(client: EvisealClient, case_id: str) -> list[ItemVersionView]:
    """Return the case's stored item versions, oldest intake first.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded or
            the person may no longer see it.
    """
    try:
        return client.items(case_id)
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(SESSION_ENDED, session_ended=True) from exc
        if exc.status_code == 403:
            raise FrontendError(ITEMS_REFUSED) from exc
        raise FrontendError(ITEMS_FAILED) from exc


def backend_version(client: EvisealClient) -> str | None:
    """Return the backend's version, or None if it does not answer."""
    try:
        return client.health().version
    except EvisealError:
        return None
