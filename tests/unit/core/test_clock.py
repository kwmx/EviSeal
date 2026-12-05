"""Tests for record timestamps and the injectable clock.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (timestamps)
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from eviseal.core.clock import FixedClock, format_timestamp, parse_timestamp


def test_format_drops_fractions_and_converts_to_utc() -> None:
    riyadh = timezone(timedelta(hours=3))
    moment = datetime(2026, 12, 12, 12, 30, 0, 999_999, tzinfo=riyadh)
    assert format_timestamp(moment) == "2026-12-12T09:30:00Z"


def test_format_refuses_naive_datetime() -> None:
    with pytest.raises(ValueError, match="timezone"):
        format_timestamp(datetime(2026, 12, 12, 9, 30))  # Naive on purpose.


def test_parse_round_trip() -> None:
    text = "2026-12-12T09:30:00Z"
    parsed = parse_timestamp(text)
    assert parsed == datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    assert format_timestamp(parsed) == text


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-12T09:30:00+00:00",  # offset instead of Z
        "2026-1-5T9:3:0Z",  # unpadded fields, which strptime would accept
        "2026-12-12T09:30:0\u0661Z",  # Arabic-Indic digit
        "2026-12-12T09:30:00.5Z",  # fractions of a second
    ],
)
def test_parse_rejects_other_forms(text: str) -> None:
    with pytest.raises(ValueError):
        parse_timestamp(text)


def test_fixed_clock_moves_only_when_told(fixed_clock: FixedClock) -> None:
    start = fixed_clock.now()
    assert fixed_clock.now() == start
    fixed_clock.advance(86_401)
    assert fixed_clock.now() - start == timedelta(seconds=86_401)
