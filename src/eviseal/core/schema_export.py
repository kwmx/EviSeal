"""Export JSON Schema files for the eviSeal record formats.

The schema files in schemas/ let tools that do not use Python check the shape of
eviSeal records. They are generated from the models in eviseal.core.records and
eviseal.core.keys, which stay authoritative. Never edit a schema file by hand.

Regenerate after changing a model, from the repository root:
    python -m eviseal.core.schema_export schemas

tests/unit/core/test_schema_export.py fails when the committed files no longer
match the models, so a forgotten regeneration is caught in CI.

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: docs/records.md (JSON Schemas), schemas/README.md
"""

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from eviseal.core.constants import SCHEMA_VERSION
from eviseal.core.keys import PublicKeyFile
from eviseal.core.records import (
    Approval,
    Checkpoint,
    CustodyEntry,
    IntakeCertificate,
    Inventory,
    Manifest,
    Receipt,
    Record,
    TreeLeaf,
    VerificationReport,
)

JSON_SCHEMA_DIALECT: Final = "https://json-schema.org/draft/2020-12/schema"

# File stem for each exported model. Tree rows appear inside TreeLeaf,
# Inventory and Manifest, so they need no file of their own.
EXPORTED_MODELS: Final[dict[str, type[Record]]] = {
    "intake-certificate": IntakeCertificate,
    "inventory": Inventory,
    "custody-entry": CustodyEntry,
    "checkpoint": Checkpoint,
    "approval": Approval,
    "manifest": Manifest,
    "tree-leaf": TreeLeaf,
    "verification-report": VerificationReport,
    "receipt": Receipt,
    "public-key-file": PublicKeyFile,
}


def build_schemas() -> dict[str, str]:
    """Return each schema file's name and its exact text."""
    files = {}
    for stem, model in EXPORTED_MODELS.items():
        schema = {
            "$schema": JSON_SCHEMA_DIALECT,
            "$id": f"urn:eviseal:{SCHEMA_VERSION}:{stem}",
            **model.model_json_schema(by_alias=True),
        }
        files[f"{stem}.schema.json"] = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    return files


def write_schemas(out_dir: Path) -> list[Path]:
    """Write every schema file into ``out_dir`` and return the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in build_schemas().items():
        path = out_dir / name
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)
    return written


def main(argv: Sequence[str] | None = None) -> int:
    """Write the schemas into the folder named on the command line."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("Usage: python -m eviseal.core.schema_export <output folder>", file=sys.stderr)
        return 2
    for path in write_schemas(Path(args[0])):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
