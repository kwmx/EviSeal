"""Exception types shared across eviSeal.

When to raise and when to return:
    A verification check that finds a problem is an expected outcome, not an
    error. Check functions return a CheckResult (eviseal.core.results) with status
    Failed or Inconclusive and never raise for a bad signature, a missing member
    or a stale checkpoint.

    Raise one of the exceptions below when the code cannot do what was asked: the
    caller lacks permission, the input breaks a safety limit, a record cannot be
    encoded, or storage failed. The HTTP API maps each type to a status code in
    eviseal.server.api.errors.

Every exception message must be safe to show a user. Never put passwords, tokens,
private key material or evidence content in a message.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (errors and results)
"""


class EvisealError(Exception):
    """Base class for every eviSeal exception. Catch this, not Exception."""


class RecordFormatError(EvisealError):
    """A record cannot be encoded or decoded under the eviSeal format.

    Examples: a float in a signed record, an integer outside the safe range, or
    JSON that does not match the record's schema.
    """


class KeyMaterialError(EvisealError):
    """A key file is missing, unreadable, has the wrong type or the wrong role."""


class SigningError(EvisealError):
    """Signing failed. The caller must publish nothing (A4 view 04)."""


class AuthenticationError(EvisealError):
    """The caller's identity could not be established (bad login or session)."""


class AuthorizationError(EvisealError):
    """The caller is known but not allowed to do this.

    Services raise this after logging the denied attempt. Seeing an item in a case
    list never grants permission to open, export or delete it (A4 view 14).
    """


class NotFoundError(EvisealError):
    """The requested case, item, request or transfer does not exist."""


class ConflictError(EvisealError):
    """The request clashes with stored state.

    Examples: an upload chunk at the wrong offset, or the same authenticated
    sender and transfer ID arriving with different bytes (scenario X2).
    """


class InvalidRequestError(EvisealError):
    """The request is well formed but asks for something the rules do not allow.

    Examples: a password shorter than the minimum, an ID with characters
    outside the identifier alphabet, or assigning a role that cannot be
    assigned on a case.
    """


class UnsafeInputError(EvisealError):
    """Untrusted input cannot be accepted for processing at all.

    Examples: an upload or request body larger than the configured maximum, or a
    received ZIP that is absent, unreadable or over the input limit before it can
    be frozen. The CLI exits with code 2 and makes no decision (A4 view 05).

    Unsafe content inside a fully read ZIP, such as an absolute or '..' path, a
    duplicate name or an excessive expansion ratio (S1 to S3), is not this error.
    The screen reports it as a Failed check, because A4 requires a Reject
    decision with a receipt for it (A4 section 3.5 and Appendix B.7).
    """


class TooLargeError(UnsafeInputError):
    """Input is larger than a configured limit: an upload, a chunk or a body.

    The HTTP API answers 413. Kept apart from other unsafe input so clients can
    tell that a smaller request would be accepted.
    """


class StorageError(EvisealError):
    """A durable write or commit did not complete.

    The caller must not publish a decision or receipt (A4 view 05).
    """


class InsufficientStorageError(StorageError):
    """There is not enough free disk space to accept the request safely.

    The HTTP API answers 507, so a client knows to wait or ask an operator
    rather than retry at once.
    """


class NotBuiltError(EvisealError, NotImplementedError):
    """A planned function exists as a typed stub but has no body yet.

    Each stub names the task that will build it, so ``git grep NotBuiltError``
    lists the remaining work. The CLIs catch this error and exit with code 1.
    Remove the raise when the task lands; never ship a pilot build that still
    raises it on a required path.
    """

    def __init__(self, task_id: str, what: str) -> None:
        """Record which task owns the missing function.

        Args:
            task_id: Task from docs/plan.md, for example "FAI-1".
            what: The function or command that is missing, for example
                "codec.canonicalize".
        """
        super().__init__(f"{what} is not built yet (task {task_id}, see docs/plan.md).")
        self.task_id = task_id
        self.what = what
