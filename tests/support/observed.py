"""Measure the members of an export ZIP for tests, until the archive screen exists.

observe reads every member of a ZIP with zipfile and hashes it with
codec.digest_stream, giving the ObservedFile rows that package.check_members
compares with the manifest. It does none of the screen's safety checks, so use
it only on ZIPs a test built itself.

This is a temporary stand-in. When the archive screen lands (SAE-1, #22),
tests switch to eviseal.cli.screen and this module is removed, so the same
measurement does not live in two places.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: docs/testing.md (scenario inputs), src/eviseal/core/package.py
"""

import zipfile
from pathlib import Path

from eviseal.core import codec
from eviseal.core.package import ObservedFile


def observe(zip_path: Path) -> list[ObservedFile]:
    """Return one ObservedFile per member of ``zip_path``, in central directory order."""
    observed = []
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            with archive.open(info) as member:
                sha256, size = codec.digest_stream(member)
            observed.append(ObservedFile(path=info.filename, size=size, sha256=sha256))
    return observed
