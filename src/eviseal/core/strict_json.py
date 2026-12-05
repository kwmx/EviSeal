"""Strict JSON reading for anything that comes from outside the process.

Python's json module accepts input that eviSeal must refuse. It keeps the last
value when an object repeats a key, so two readers of the same bytes could see
different records. It also accepts NaN and Infinity, which are not JSON, and
floats, which eviSeal records never contain (A4 section 3.1). ``loads_strict``
refuses all of these before any model sees the data.

Both eviseal.core.codec.parse_record (records from ZIPs and checkpoint files)
and eviseal.core.keys (key files) read JSON through this module.

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: docs/records.md (encoding), docs/security.md
"""

import json
from typing import NoReturn

from eviseal.core.errors import RecordFormatError


def loads_strict(data: bytes) -> object:
    """Decode UTF-8 JSON bytes, refusing duplicate keys, floats, NaN and Infinity.

    Raises:
        RecordFormatError: If the bytes are not UTF-8, are not JSON, are nested
            too deeply, or contain anything listed above.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RecordFormatError("The JSON is not valid UTF-8.") from exc

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise RecordFormatError(f"The JSON is malformed at line {exc.lineno}.") from exc
    except RecursionError as exc:
        raise RecordFormatError("The JSON is nested too deeply.") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build an object, refusing any key that appears twice."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RecordFormatError(f"The JSON repeats the key {key!r}.")
        result[key] = value
    return result


def _reject_float(text: str) -> NoReturn:
    """Refuse a number with a fraction or exponent."""
    raise RecordFormatError(f"The JSON contains a non-integer number ({text[:20]}).")


def _reject_constant(text: str) -> NoReturn:
    """Refuse NaN, Infinity and -Infinity, which are not valid JSON."""
    raise RecordFormatError(f"The JSON contains {text}, which is not a JSON value.")
