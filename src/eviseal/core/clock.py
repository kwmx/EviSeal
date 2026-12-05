"""Time handling: one timestamp format and an injectable clock.

Records store time as a UTC string with whole seconds, such as
``2026-12-12T09:30:00Z``. One fixed text form means the same moment always
produces the same canonical bytes on the server and on the verifier.

Code that needs the current time takes a Clock argument instead of calling
datetime.now() directly. Tests pass a FixedClock, which makes age checks such as
"one second too old" (scenario H6) repeatable.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (timestamps), docs/conventions.md (time)
"""

from datetime import UTC, datetime, timedelta
from typing import Final, Protocol

# strftime/strptime pattern for record timestamps. Keep it in step with the
# UtcTimestamp pattern in eviseal.core.records.
TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"


class Clock(Protocol):
    """Anything that can tell the current time as an aware UTC datetime."""

    def now(self) -> datetime:
        """Return the current moment in UTC."""
        ...


class SystemClock:
    """Clock backed by the machine's system time. Use this outside tests."""

    def now(self) -> datetime:
        """Return the current moment in UTC."""
        return datetime.now(UTC)


class FixedClock:
    """Clock that returns a set moment until told to move. For tests."""

    def __init__(self, moment: datetime) -> None:
        """Start the clock at ``moment``, which must carry a timezone."""
        self._moment = _require_aware(moment)

    def now(self) -> datetime:
        """Return the stored moment."""
        return self._moment

    def advance(self, seconds: int) -> None:
        """Move the clock forward by whole seconds."""
        self._moment += timedelta(seconds=seconds)


def format_timestamp(moment: datetime) -> str:
    """Return the record form of ``moment``: UTC, whole seconds, trailing Z.

    Fractions of a second are dropped, not rounded, so the stored time is never
    later than the real one.

    Raises:
        ValueError: If ``moment`` has no timezone. A naive datetime is ambiguous.
    """
    return _require_aware(moment).astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def parse_timestamp(text: str) -> datetime:
    """Parse a record timestamp into an aware UTC datetime.

    Raises:
        ValueError: If ``text`` is not exactly in the record form.
    """
    parsed = datetime.strptime(text, TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    # strptime also accepts unpadded fields ("2026-1-5T9:3:0Z") and non-ASCII
    # digits. Only the one canonical spelling is a valid record timestamp.
    if format_timestamp(parsed) != text:
        raise ValueError(f"Not a record timestamp: {text!r}. Expected YYYY-MM-DDTHH:MM:SSZ.")
    return parsed


def _require_aware(moment: datetime) -> datetime:
    """Return ``moment`` unchanged, or raise if it has no timezone."""
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("Timestamps must carry a timezone; got a naive datetime.")
    return moment
