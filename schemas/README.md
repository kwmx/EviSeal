# JSON Schemas

JSON Schema files (draft 2020-12) for every eviSeal record type, the Merkle tree leaf and the public key file. They let tools that do not use Python check record shapes. Owner: Faisal Alhisan (@kwmx), task FAI-1.

The models in `src/eviseal/core/records.py` and `src/eviseal/core/keys.py` stay authoritative. Never edit a schema file by hand: change the model, then regenerate from the repository root and commit both in the same pull request.

```bash
python -m eviseal.core.schema_export schemas
```

`tests/unit/core/test_schema_export.py` fails when these files no longer match the models. Each file's `$id` carries the schema version from `SCHEMA_VERSION` in `src/eviseal/core/constants.py`.
