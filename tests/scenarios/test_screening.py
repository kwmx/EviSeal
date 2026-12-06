"""Screening scenarios S1, S2 and S3 at the archive screen (A4 Appendix B).

Each test adds one unsafe member to the valid N1 ZIP and screens it. The
archive_screen check must fail with the scenario's reason, and the catalogue
must expect Reject for it. The full run to Reject with a signed receipt is
tested once eviseal verify exists (SAE-3 part 2).

Owner: Saeed Alzahrani (@salza93), task SAE-1
Design: A4 Appendix B.7, docs/security.md (ZIP handling), evaluation/expected/scenarios.csv
"""

import shutil
import zipfile
from pathlib import Path

import pytest

from eviseal.cli.screen import DEFAULT_ZIP_LIMITS, SCREEN_CHECK, screen_zip
from eviseal.core import package
from eviseal.core.results import CheckStatus
from support.scenarios import expected_outcome
from support.transfers import ITEM_ID, VERSION, N1Transfer, build_n1


@pytest.fixture
def n1(tmp_path: Path) -> N1Transfer:
    return build_n1(tmp_path)


def add_member(n1: N1Transfer, tmp_path: Path, info: zipfile.ZipInfo, data: bytes) -> Path:
    """Return a copy of the N1 ZIP with one more member."""
    target = tmp_path / "changed.zip"
    shutil.copyfile(n1.zip_path, target)
    with zipfile.ZipFile(target, "a") as archive:
        archive.writestr(info, data)
    return target


def assert_screen_rejects(zip_path: Path, tmp_path: Path, scenario: str) -> None:
    screened = screen_zip(zip_path, tmp_path / "frozen.zip", DEFAULT_ZIP_LIMITS)
    assert screened.result.check == SCREEN_CHECK
    assert (screened.result.status, screened.result.reason) == (CheckStatus.FAILED, scenario)
    assert expected_outcome(scenario) == "Reject"


@pytest.mark.scenario("S1")
def test_s1_a_dot_dot_path_fails_the_screen(n1: N1Transfer, tmp_path: Path) -> None:
    target = add_member(n1, tmp_path, zipfile.ZipInfo("../outside.txt"), b"escape")
    assert_screen_rejects(target, tmp_path, "S1")


@pytest.mark.scenario("S2")
def test_s2_a_duplicate_name_fails_the_screen(n1: N1Transfer, tmp_path: Path) -> None:
    exhibit = package.exhibit_path(ITEM_ID, VERSION)
    with pytest.warns(UserWarning, match="Duplicate name"):
        target = add_member(n1, tmp_path, zipfile.ZipInfo(exhibit), b"second copy")
    assert_screen_rejects(target, tmp_path, "S2")


@pytest.mark.scenario("S3")
def test_s3_an_expansion_over_the_ratio_fails_the_screen(n1: N1Transfer, tmp_path: Path) -> None:
    info = zipfile.ZipInfo("exhibits/bomb")
    info.compress_type = zipfile.ZIP_DEFLATED
    target = add_member(n1, tmp_path, info, bytes(4 * 1024 * 1024))
    assert_screen_rejects(target, tmp_path, "S3")
