"""Typed client for the eviSeal backend HTTP API.

Each backend endpoint gets one method here that sends the request and returns the
matching model from eviseal.contracts.api. Callers never handle raw HTTP:
transport failures become BackendUnavailableError and error replies become
ApiError with the backend's error code and message.

Usage:
    with EvisealClient("http://127.0.0.1:8000") as client:
        session = client.login(username, password)
        cases = client.cases()

After login the client sends the session token as a bearer token on every
request; logout ends the session and forgets the token. The client never logs
the token or the password. A frontend that keeps the token between page loads
can pass it back in with ``token=`` when it creates the client.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""

from types import TracebackType
from typing import Self

import httpx
from pydantic import BaseModel, ValidationError

from eviseal.contracts.api import (
    API_PREFIX,
    CaseListResponse,
    CaseSummary,
    ErrorResponse,
    HealthResponse,
    SessionResponse,
    UserInfo,
)
from eviseal.core.errors import EvisealError


class BackendUnavailableError(EvisealError):
    """The backend could not be reached or did not answer in time."""


class ApiError(EvisealError):
    """The backend answered with an error status.

    Attributes:
        status_code: HTTP status of the reply.
        error: Stable error code from the backend, such as "forbidden".
    """

    def __init__(self, status_code: int, error: str, message: str) -> None:
        """Keep the status and code for callers that branch on them."""
        super().__init__(message)
        self.status_code = status_code
        self.error = error


class EvisealClient:
    """Synchronous client for one backend base URL."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Open a connection pool to ``base_url``.

        Args:
            base_url: Backend address, for example the EVISEAL_API_URL setting.
            token: Session token from sign-in, or None before sign-in.
            timeout_seconds: Limit for each request. Uploads set their own.
            transport: Replacement transport for tests.
        """
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.Client(
            base_url=base_url, headers=headers, timeout=timeout_seconds, transport=transport
        )

    def __enter__(self) -> Self:
        """Return the client for use in a ``with`` block."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the connection pool when the ``with`` block ends."""
        self.close()

    def close(self) -> None:
        """Close the connection pool."""
        self._http.close()

    def health(self) -> HealthResponse:
        """Check that the backend is up. Needs no session."""
        return self._request("GET", "/health", HealthResponse)

    def login(self, username: str, password: str) -> SessionResponse:
        """Sign in and use the new session for every later request."""
        reply = self._request(
            "POST",
            f"{API_PREFIX}/sessions",
            SessionResponse,
            json={"username": username, "password": password},
        )
        self._http.headers["Authorization"] = f"Bearer {reply.token}"
        return reply

    def logout(self) -> None:
        """End the current session and forget its token."""
        try:
            self._send("DELETE", f"{API_PREFIX}/sessions/current")
        finally:
            self._http.headers.pop("Authorization", None)

    def me(self) -> UserInfo:
        """Return the signed-in user's account details."""
        return self._request("GET", f"{API_PREFIX}/me", UserInfo)

    def cases(self) -> list[CaseSummary]:
        """List the cases the signed-in user is assigned to."""
        return self._request("GET", f"{API_PREFIX}/cases", CaseListResponse).cases

    def _request[T: BaseModel](
        self, method: str, path: str, reply_model: type[T], *, json: object | None = None
    ) -> T:
        """Send one request and return the reply parsed as ``reply_model``.

        Every endpoint method that expects a body goes through here, so all of
        them raise the same two error types and nothing else.

        Raises:
            BackendUnavailableError: If the request could not be completed.
            ApiError: If the backend replied with an error status, or with a
                body that does not match ``reply_model``.
        """
        response = self._send(method, path, json=json)
        try:
            return reply_model.model_validate_json(response.content)
        except ValidationError as exc:
            raise ApiError(
                response.status_code,
                "unexpected_response",
                "The backend sent a reply this client does not understand.",
            ) from exc

    def _send(self, method: str, path: str, *, json: object | None = None) -> httpx.Response:
        """Send one request and return the successful response.

        Raises:
            BackendUnavailableError: If the request could not be completed.
            ApiError: If the backend replied with an error status.
        """
        try:
            response = self._http.request(method, path, json=json)
        except httpx.TransportError as exc:
            raise BackendUnavailableError(
                f"Could not reach the eviSeal backend at {self._http.base_url}."
            ) from exc
        if response.is_error:
            raise _api_error_from(response)
        return response


def _api_error_from(response: httpx.Response) -> ApiError:
    """Turn an error reply into ApiError, even when its body is not ErrorResponse."""
    try:
        body = ErrorResponse.model_validate_json(response.content)
    except ValidationError:
        return ApiError(
            response.status_code,
            "unexpected_response",
            f"The backend returned status {response.status_code}.",
        )
    return ApiError(response.status_code, body.error, body.message)
