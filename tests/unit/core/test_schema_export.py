"""Tests that the committed JSON Schema files match the record models.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (JSON Schemas)
"""

import json
from pathlib import Path

from eviseal.core.schema_export import build_schemas, main

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = REPO_ROOT / "schemas"


def test_committed_schemas_match_models() -> None:
    expected = build_schemas()
    committed = {path.name: path.read_text(encoding="utf-8") for path in SCHEMA_DIR.glob("*.json")}
    assert committed.keys() == expected.keys(), (
        "Regenerate with: python -m eviseal.core.schema_export schemas"
    )
    for name, text in expected.items():
        assert committed[name] == text, f"{name} is stale. Regenerate the schemas."


def test_schemas_use_json_names() -> None:
    manifest = json.loads(build_schemas()["manifest.schema.json"])
    assert {"type", "schema", "signer_key_id", "signature"} <= manifest["properties"].keys()
    assert "record_type" not in manifest["properties"]
    assert manifest["additionalProperties"] is False


def test_main_writes_files(tmp_path: Path) -> None:
    assert main([str(tmp_path)]) == 0
    assert (tmp_path / "receipt.schema.json").is_file()
    assert main([]) == 2
