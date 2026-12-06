"""Tests for package.record_cap, the size cap the archive screen applies per member.

Owner: Saeed Alzahrani (@salza93), task SAE-1
Design: docs/records.md (ZIP layout), docs/security.md (record member caps)
"""

import pytest

from eviseal.core import package
from eviseal.core.constants import (
    MAX_CUSTODY_LOG_BYTES,
    MAX_INVENTORY_BYTES,
    MAX_RECORD_MEMBER_BYTES,
)


@pytest.mark.parametrize(
    ("path", "cap"),
    [
        pytest.param(package.MANIFEST_PATH, MAX_RECORD_MEMBER_BYTES, id="manifest"),
        pytest.param(
            package.certificate_path("item-001", 1), MAX_RECORD_MEMBER_BYTES, id="certificate"
        ),
        pytest.param(package.approval_path("approval-001"), MAX_RECORD_MEMBER_BYTES, id="approval"),
        pytest.param(package.inventory_path("item-001", 1), MAX_INVENTORY_BYTES, id="inventory"),
        pytest.param(package.CUSTODY_LOG_PATH, MAX_CUSTODY_LOG_BYTES, id="custody-log"),
        pytest.param(package.exhibit_path("item-001", 1), None, id="exhibit"),
        pytest.param("notes/readme.txt", None, id="other"),
    ],
)
def test_each_record_member_has_its_cap(path: str, cap: int | None) -> None:
    assert package.record_cap(path) == cap
