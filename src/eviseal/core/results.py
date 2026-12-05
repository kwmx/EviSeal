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

    0, 3 and 4 come from A4 view 03. Codes 1 and 2 cover runs that end without a
    decision: a signing or storage failure (1) and a missing, unreadable or
    oversized input (2). Codes 1 and 2 are proposals to confirm when the CLI
    contract is frozen.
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
        check: Stable check name, such as "package_root" or "custody_chain".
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
