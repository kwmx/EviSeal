"""pytest plugin: save the receiver inputs of each scenario test for SAE-8.

    EVISEAL_CAPTURE=<folder> python -m pytest tests/scenarios -m scenario \
        -p capture_inputs -q

(evaluation/scripts on PYTHONPATH.) The scenario tests stay the one
definition of each eviSeal input. Every receiver scenario reaches eviseal
verify through support.receiver_runs.verify, which calls run_verify. This
plugin wraps that run_verify and, before each call, copies what the call is
given into <folder>/<scenario>/<test>/call-<n>/:

    archive.zip   the ZIP
    receiver/     the policy, its key files and the receiver's signing key
    checkpoint    the checkpoint file, when one is given
    store/        the store as it was before the call, when it exists
    inputs.json   file names, the run's clock time, the exit code in pytest

run_pairs.py later runs the real eviseal verify CLI on the last call of each
test, at the recorded clock time, under GNU time. The tests still run as
usual, so a capture whose tests fail is not used.

With EVISEAL_FRESH_KEYS=1 the plugin installs fresh_keys first, so each
repetition's captures use new keys (A4 section 5.3).

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.2 and 5.3, issue #46
"""

import json
import os
import re
import shutil
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

TESTS = Path.cwd() / "tests"  # run from the repository root, or /opt/eviseal in the image
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

if os.environ.get("EVISEAL_FRESH_KEYS") == "1":
    import fresh_keys

    fresh_keys.install()

import support.receiver_runs  # noqa: E402 - after the key swap

FOLDER = Path(os.environ.get("EVISEAL_CAPTURE", "captured"))
_current: dict[str, Any] = {}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("_")[:120]


def _copy(source: Path | None, target: Path) -> str | None:
    if source is None or not source.exists():
        return None
    if source.is_dir():
        shutil.copytree(source, target)
    else:
        shutil.copyfile(source, target)
    return target.name


_real_run_verify = support.receiver_runs.run_verify


def _capturing_run_verify(zip_path: Path, **options: Any) -> Any:
    folder = _current.get("folder")
    if folder is None:
        return _real_run_verify(zip_path, **options)
    _current["calls"] += 1
    call = folder / f"call-{_current['calls']}"
    call.mkdir(parents=True)
    policy = Path(options["policy_path"])
    signing_key = Path(options["signing_key_path"])
    receiver = call / "receiver"
    shutil.copytree(policy.parent, receiver)
    if signing_key.parent != policy.parent:
        shutil.copyfile(signing_key, receiver / signing_key.name)
    record = {
        "test": _current["nodeid"],
        "scenario": _current["scenario"],
        "archive": _copy(Path(zip_path), call / "archive.zip"),
        "policy": f"receiver/{policy.name}",
        "signing_key": f"receiver/{signing_key.name}",
        "checkpoint": _copy(options.get("checkpoint_path"), call / "checkpoint"),
        "store": _copy(Path(options["store_dir"]), call / "store"),
        "time": options["clock"].now().isoformat(),
    }
    exit_code = _real_run_verify(zip_path, **options)
    record["exit_code_in_pytest"] = int(exit_code)
    (call / "inputs.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return exit_code


support.receiver_runs.run_verify = _capturing_run_verify


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, Any, None]:
    """Name each scenario test's capture folder while the test runs."""
    marker = item.get_closest_marker("scenario")
    if marker is None:
        yield
        return
    scenario = str(marker.args[0])
    _current.update(
        scenario=scenario,
        nodeid=item.nodeid,
        folder=FOLDER / scenario / _slug(item.name),
        calls=0,
    )
    outcome = yield
    folder = _current.pop("folder")
    if folder.exists():
        passed = outcome.excinfo is None
        (folder / "test.json").write_text(json.dumps({"passed": passed}), encoding="utf-8")
