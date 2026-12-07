"""Fresh keys for one SAE-8 repetition, in place of the fixed test keys.

A4 section 5.3 starts each repetition with fresh keys. The scenario builders
take every key from tests/support/transfers.py's seeded_key, which derives the
same key from an ID on every run. install() replaces it, for one process,
with a function that generates a new random key the first time it sees an ID
and role and returns that key after.

Install it before any support module is imported: policies.py and stores.py
copy seeded_key at import, and stores.py builds RECEIVER_KEY from it then.

This is the only place the swap happens. If build_n1 gets a key option
instead (asked on #46), install() becomes a call to that option.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.3, issue #46
"""

import sys
from pathlib import Path

from eviseal.core.keys import KeyRole, SigningKey, generate_signing_key


def install() -> None:
    """Make support.transfers.seeded_key return fresh keys for this process."""
    if any(name == "support" or name.startswith("support.") for name in sys.modules):
        raise RuntimeError("Install fresh keys before any support module is imported.")
    tests = str(Path.cwd() / "tests")  # run from the repository root or /opt/eviseal
    if tests not in sys.path:
        sys.path.insert(0, tests)
    import support.transfers

    keys: dict[tuple[str, KeyRole], SigningKey] = {}

    def fresh_key(key_id: str, role: KeyRole) -> SigningKey:
        if (key_id, role) not in keys:
            keys[key_id, role] = generate_signing_key(key_id, role)
        return keys[key_id, role]

    support.transfers.seeded_key = fresh_key  # type: ignore[assignment]
