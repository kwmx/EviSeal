"""Tests for tracing each evaluation run to the exact scripts that made it.

Every run.json records scripts_commit (#84). These tests cover the rest: a
run whose checkout has uncommitted changes outside evaluation/runs/ is
stopped unless it is a practice run, and run.json says whether the checkout
had changes and which. The checkouts here are throwaway Git repositories.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: evaluation/README.md (Freeze day and run day), issue #46
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "evaluation" / "scripts"))

import common
import run_pairs
from common import local_changes, require_clean

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A committed checkout with one script and an empty results folder."""
    repo = tmp_path / "repo"
    (repo / "evaluation" / "scripts").mkdir(parents=True)
    (repo / "evaluation" / "scripts" / "run_pairs.py").write_text("print('run')\n")
    git(repo, "init", "--quiet")
    git(repo, "config", "user.email", "test@example.test")
    git(repo, "config", "user.name", "Test")
    git(repo, "add", ".")
    git(repo, "commit", "--quiet", "-m", "scripts")
    common._status_at_start.cache_clear()
    return repo


def changes_now(repo: Path) -> tuple[str, ...]:
    common._status_at_start.cache_clear()
    return local_changes(repo)


def test_a_clean_checkout_has_no_changes(checkout: Path) -> None:
    assert changes_now(checkout) == ()
    require_clean(allow_dirty=False, repo=checkout)


def test_edited_and_new_files_count_as_changes(checkout: Path) -> None:
    (checkout / "evaluation" / "scripts" / "run_pairs.py").write_text("print('edited')\n")
    (checkout / "notes.txt").write_text("scratch\n")
    changes = changes_now(checkout)
    assert any(line.endswith("evaluation/scripts/run_pairs.py") for line in changes)
    assert "?? notes.txt" in changes


def test_run_results_never_count_as_changes(checkout: Path) -> None:
    results = checkout / "evaluation" / "runs" / "receiver" / "N1" / "rep1"
    results.mkdir(parents=True)
    (results / "run.json").write_text("{}\n")
    assert changes_now(checkout) == ()


def test_an_official_run_stops_on_changes_and_names_them(checkout: Path) -> None:
    (checkout / "evaluation" / "scripts" / "run_pairs.py").write_text("print('edited')\n")
    changes_now(checkout)
    with pytest.raises(SystemExit) as stopped:
        require_clean(allow_dirty=False, repo=checkout)
    message = str(stopped.value)
    assert "evaluation/scripts/run_pairs.py" in message
    assert "--allow-dirty" in message


def test_a_practice_run_goes_on_with_changes(checkout: Path) -> None:
    (checkout / "notes.txt").write_text("scratch\n")
    changes_now(checkout)
    require_clean(allow_dirty=True, repo=checkout)


@pytest.mark.parametrize(
    "changes", [(), ("?? notes.txt",)], ids=["clean", "practice run with changes"]
)
def test_run_json_records_the_scripts_and_their_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changes: tuple[str, ...]
) -> None:
    monkeypatch.setattr(run_pairs, "scripts_commit", lambda: "c0ffee")
    monkeypatch.setattr(run_pairs, "local_changes", lambda: changes)
    out, target = tmp_path / "out", tmp_path / "runs"
    out.mkdir()
    run_pairs.keep(out, target, {"scenario": "N1", "tool": "eviseal"})
    record = common.read_json(target / "run.json")
    assert record["scenario"] == "N1"
    assert record["scripts_commit"] == "c0ffee"
    assert record["scripts_dirty"] is bool(changes)
    assert record["scripts_changes"] == list(changes)


def test_untracked_files_count_even_if_git_is_told_to_hide_them(checkout: Path) -> None:
    git(checkout, "config", "status.showUntrackedFiles", "no")
    (checkout / "evaluation" / "scripts" / "new_reader.py").write_text("print('new')\n")
    assert "?? evaluation/scripts/new_reader.py" in changes_now(checkout)


def test_every_caller_gets_the_state_the_run_started_with(
    checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # As in a run: require_clean checks the default checkout, keep() asks again later.
    monkeypatch.setattr(common, "REPO", checkout)
    script = checkout / "evaluation" / "scripts" / "run_pairs.py"
    script.write_text("print('edited')\n")
    require_clean(allow_dirty=True)
    started = local_changes()
    script.write_text("print('run')\n")  # the edit is undone mid-run
    assert local_changes() == local_changes(checkout) == started != ()
