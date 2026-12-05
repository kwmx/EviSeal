"""Checks that every file follows the repository conventions.

These tests turn rules from docs/conventions.md into failures you see before
review:
    Every Python file starts with a docstring that explains it and names an owner.
    Every config, Docker and YAML file starts with a comment saying what it is.
    The scenario catalogue still matches the counts published in A4.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (file headers), docs/testing.md (scenario catalogue)
"""

import ast
import csv
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

# Files whose first line must be a "#" comment that says what the file is.
COMMENT_HEADER_NAMES = {
    ".gitignore",
    ".gitattributes",
    ".dockerignore",
    ".editorconfig",
    ".env.example",
    "docker-compose.yml",
}
COMMENT_HEADER_SUFFIXES = {".toml", ".yml", ".yaml", ".ini", ".Dockerfile"}


def _repo_files() -> list[Path]:
    """Files Git tracks or would track: committed, staged and new files not ignored.

    Asking Git means virtual environments, caches and generated data are skipped
    whatever they are called, because .gitignore already excludes them.
    """
    git = shutil.which("git")
    if git is None:
        # Header tests then collect nothing; the catalogue tests still run.
        return []
    listing = subprocess.run(  # noqa: S603  Fixed arguments, no user input.
        [git, "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    )
    names = listing.stdout.decode("utf-8").split("\0")
    return [REPO_ROOT / name for name in names if name and (REPO_ROOT / name).is_file()]


def _python_files() -> list[Path]:
    """Python sources, including migration versions, which need a header too."""
    return [path for path in _repo_files() if path.suffix == ".py"]


def _comment_header_files() -> list[Path]:
    """Config, Docker and YAML files that need a comment header."""
    return [
        path
        for path in _repo_files()
        if path.name in COMMENT_HEADER_NAMES
        or path.suffix in COMMENT_HEADER_SUFFIXES
        or path.name.endswith(".Dockerfile")
    ]


@pytest.mark.parametrize("path", _python_files(), ids=lambda p: str(p.relative_to(REPO_ROOT)))
def test_python_file_has_header_with_owner(path: Path) -> None:
    docstring = ast.get_docstring(ast.parse(path.read_text(encoding="utf-8")))
    assert docstring, "Start the file with a docstring that explains what it is."
    assert docstring.splitlines()[0].strip(), "The docstring's first line must be a summary."
    owner = re.search(r"^Owner: (.+)$", docstring, re.MULTILINE)
    assert owner, "Add an 'Owner: <name> (@github-handle)' line to the file's docstring."
    assert "<" not in owner.group(1), "Replace the template placeholder in the Owner line."


@pytest.mark.parametrize(
    "path", _comment_header_files(), ids=lambda p: str(p.relative_to(REPO_ROOT))
)
def test_config_file_starts_with_comment(path: Path) -> None:
    first_line = path.read_text(encoding="utf-8").splitlines()[0]
    assert first_line.startswith("#"), "Start the file with a comment that says what it is."


def _scenario_rows() -> list[dict[str, str]]:
    """Rows of evaluation/expected/scenarios.csv, skipping comment lines."""
    path = REPO_ROOT / "evaluation" / "expected" / "scenarios.csv"
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line[:1] != "#"]
    return list(csv.DictReader(lines))


def test_scenario_catalogue_matches_a4_counts() -> None:
    rows = _scenario_rows()
    ids = [row["id"] for row in rows]
    assert len(ids) == 51, "A4 Appendix B defines 51 scenarios."
    assert len(set(ids)) == 51, "Scenario IDs must be unique."

    # A4 section 5.1: 44 receiver decisions, 1 sender, 4 receipt and 2 retry cases.
    assert Counter(row["stage"] for row in rows) == {
        "receiver": 44,
        "sender": 1,
        "receipt": 4,
        "retry": 2,
    }
    # A4 section 5.1: 5 Accept, 11 Hold and 28 Reject among receiver decisions.
    receiver = Counter(row["expected"] for row in rows if row["stage"] == "receiver")
    assert receiver == {"Accept": 5, "Hold": 11, "Reject": 28}


def test_scenario_catalogue_requirements_are_known() -> None:
    known = {f"RQ{number}" for number in range(1, 15)}
    for row in _scenario_rows():
        requirements = set(row["requirements"].split())
        assert requirements, f"{row['id']} must map to at least one requirement."
        assert requirements <= known, f"{row['id']} names an unknown requirement."
