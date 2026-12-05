"""Helpers shared by tests in several folders.

pytest puts the tests folder on the import path (pythonpath in pyproject.toml),
so test files import these as ``from support.<module> import ...``. Fixtures
stay in conftest.py files; plain constants and builders that several areas need
live here: accounts.py (test password) and transfers.py (the N1 transfer
builder from task FAI-7).

Owner: Faisal Alhisan (@kwmx)
Design: docs/testing.md
"""
