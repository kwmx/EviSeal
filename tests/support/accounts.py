"""Test accounts: the shared test password and the type of the user factory.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: docs/testing.md
"""

from collections.abc import Callable
from typing import Any

# Test-only password, long enough for the 12-character rule. Never use it
# outside tests.
TEST_PASSWORD = "correct horse battery staple"

# The create_user fixture: call it with a username to get a UserView.
CreateUser = Callable[..., Any]
