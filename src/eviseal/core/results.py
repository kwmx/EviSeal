"""Check results, transfer decisions and CLI exit codes.

Every check reports one of three statuses (A4 view 03): Verified, Failed or
Inconclusive. The receiver turns the results of its required checks into a
decision: Reject if any required check failed, otherwise Hold if any is
unresolved, otherwise Accept. The decision rule itself lives in the receiver
(eviseal.cli.decision). This module only defines the shared vocabulary.

Owner: Faisal Alhisan (@kwmx)
Design: A4 views 03 and 05, docs/records.md
"""

from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict, Field


class CheckStatus(StrEnum):
    """Outcome of one check."""

    VERIFIED = "Verified"
    FAILED = "Failed"
    INCONCLUSIVE = "Inconclusive"


class ExitCode(IntEnum):
    """Process exit codes for the companion CLI.

    0, 3 and 4 come from A4 view 03. Codes 1 and 2 end a run without a decision:
    no report or receipt is published and the receiver store does not change.

    2 means an input is missing, unreadable, too large, cut off while being
    frozen, malformed or invalid: the ZIP, the policy file, a trusted key file,
    the receiver key file with its passphrase and role, or the command line.
    1 means signing the receipt or committing to the store failed after the
    inputs were accepted, or the command is not built yet.

    A checkpoint problem never ends a run, and a fully read ZIP with unsafe
    content is Reject (4) with a receipt. docs/records.md has the full rules.
    """

    ACCEPT = 0
    SERVICE_ERROR = 1
    INPUT_ERROR = 2
    HOLD = 3
    REJECT = 4


class Decision(StrEnum):
    """The receiver's decision on an exported ZIP. Working copies get none."""

    ACCEPT = "Accept"
    HOLD = "Hold"
    REJECT = "Reject"

    @property
    def exit_code(self) -> ExitCode:
        """Exit code the CLI returns after this decision is committed."""
        return {
            Decision.ACCEPT: ExitCode.ACCEPT,
            Decision.HOLD: ExitCode.HOLD,
            Decision.REJECT: ExitCode.REJECT,
        }[self]


class CheckResult(BaseModel):
    """Result of one named check, as stored in a VerificationReport.

    Attributes:
        check: Stable check name from the catalogue in docs/records.md, such as
            "package_members" or "custody_chain".
        status: Verified, Failed or Inconclusive.
        reason: Short machine-readable code. Use the A4 scenario or rule ID where
            one applies (for example "T3" or "F4"), otherwise a snake_case code.
        message: One plain sentence a receiving analyst can act on.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    check: str = Field(min_length=1, max_length=64)
    status: CheckStatus
    reason: str = Field(max_length=64)
    message: str = Field(max_length=500)

    @classmethod
    def verified(cls, check: str, message: str) -> "CheckResult":
        """Build a Verified result."""
        return cls(check=check, status=CheckStatus.VERIFIED, reason="ok", message=message)

    @classmethod
    def failed(cls, check: str, reason: str, message: str) -> "CheckResult":
        """Build a Failed result. The reason should name the proven problem."""
        return cls(check=check, status=CheckStatus.FAILED, reason=reason, message=message)

    @classmethod
    def inconclusive(cls, check: str, reason: str, message: str) -> "CheckResult":
        """Build an Inconclusive result. The reason should name the missing proof."""
        return cls(check=check, status=CheckStatus.INCONCLUSIVE, reason=reason, message=message)
