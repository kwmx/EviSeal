"""Show the files eviSeal listed inside each image of a case: its signed inventories.

The pilot's screens show an image's coverage, file count and Merkle root, but
not the files themselves (docs/decisions.md, D12). This prints what indexing
recorded and signed at intake, one row per path, as the raw-ext4-1 profile
lists it (docs/records.md). Run it from the repository root while the
Docker stack is running:

    python scripts/show_inventory.py --case-id case-demo-001

Add `--item-id` for one item. It sends itself into the backend container
(`docker compose exec`) and reads the database there, so it needs the same
Docker access as the admin commands. It only reads.

Owner: Faisal Alhisan (@kwmx), task FAI-10
Design: docs/records.md (The raw-ext4-1 profile), docs/setup.md (a demo in one step)
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

REPO: Final = Path(__file__).resolve().parents[1]
IN_CONTAINER: Final = ("docker", "compose", "exec", "-T", "backend", "python", "-")
COVERAGE_WORDS: Final = {
    "complete": "Indexed",
    "incomplete": "Coverage incomplete",
    "opaque": "Not indexed",
}

type Runner = Callable[[Sequence[str], bytes], subprocess.CompletedProcess[bytes]]


def read_case(case_id: str, item_id: str | None) -> list[dict[str, Any]]:
    """Inside the container: each item version of the case, with its inventory if it has one."""
    from sqlalchemy import select

    from eviseal.server.config import get_settings
    from eviseal.server.db.models.evidence import EvidenceItemVersion
    from eviseal.server.db.session import Database
    from eviseal.server.services import indexing

    database = Database.from_settings(get_settings())
    found = []
    try:
        with database.scope() as session:
            query = select(EvidenceItemVersion).where(EvidenceItemVersion.case_id == case_id)
            if item_id is not None:
                query = query.where(EvidenceItemVersion.item_id == item_id)
            for row in session.scalars(query.order_by(EvidenceItemVersion.intake_time)):
                inventory = indexing.load_inventory(session, case_id, row.item_id, row.version)
                found.append(
                    {
                        "item_id": row.item_id,
                        "version": row.version,
                        "file_name": row.file_name,
                        "size": row.size,
                        "coverage": row.coverage,
                        "inventory": None
                        if inventory is None
                        else inventory.model_dump(mode="json", by_alias=True),
                    }
                )
    finally:
        database.dispose()
    return found


def run_command(command: Sequence[str], stdin: bytes) -> subprocess.CompletedProcess[bytes]:
    """Run one command from the repository root and capture its output."""
    return subprocess.run(  # noqa: S603 - fixed command; the input is this file
        list(command), cwd=REPO, input=stdin, capture_output=True, check=False
    )


def fetch(case_id: str, item_id: str | None, run: Runner) -> list[dict[str, Any]]:
    """On the host: run this file in the backend container and read its JSON.

    Raises:
        SystemExit: If the container is not running or the read failed.
    """
    args = ["--inside", "--case-id", case_id]
    if item_id is not None:
        args += ["--item-id", item_id]
    result = run([*IN_CONTAINER, *args], Path(__file__).read_bytes())
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"Could not read the inventories: {message or 'is the stack running?'}")
    found: list[dict[str, Any]] = json.loads(result.stdout)
    return found


def render(items: list[dict[str, Any]]) -> str:
    """The items and their inventory rows as plain text."""
    if not items:
        return "No items in this case.\n"
    lines = []
    for item in items:
        inventory = item["inventory"]
        heading = (
            f"{item['item_id']} v{item['version']}  {item['file_name']}  "
            f"{item['size']:,} bytes  {COVERAGE_WORDS.get(item['coverage'], item['coverage'])}"
        )
        lines.append(heading)
        if inventory is None:
            lines.append(
                "  No inventory: eviSeal stored it as a whole file and listed nothing inside."
            )
            lines.append("")
            continue
        files = inventory["files"]
        lines.append(
            f"  Profile {inventory['profile']}, {len(files)} paths, "
            f"Merkle root {inventory['merkle_root'][:16]}…"
        )
        lines.append(f"  {'TYPE':<8} {'SIZE':>9}  {'SHA-256':<16}  {'INODE':>6}  PATH")
        for entry in files:
            digest = (entry["sha256"] or "-")[:16]
            target = f" -> {entry['link_target']}" if entry["link_target"] else ""
            lines.append(
                f"  {entry['type']:<8} {entry['size']:>9,}  {digest:<16}  "
                f"{entry['inode']:>6}  {entry['path']}{target}"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None, run: Runner = run_command) -> int:
    """Print the case's inventories, or with --inside, read them as JSON."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--case-id", default="case-demo-001", help="case to show")
    parser.add_argument("--item-id", help="show only this item")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    if options.inside:
        print(json.dumps(read_case(options.case_id, options.item_id)))
        return 0
    print(render(fetch(options.case_id, options.item_id, run)), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
