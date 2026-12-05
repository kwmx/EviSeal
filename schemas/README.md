# JSON Schemas

This folder will hold JSON Schema files for every eviSeal record, generated from the models in `src/eviseal/core/records.py`. They let tools that do not use Python check record shapes. Owner: Faisal Alhisan (@kwmx), task FAI-1.

The models stay authoritative. Never edit a schema file by hand: change the model, regenerate the schemas, and commit both in the same pull request. The schema version in each file matches `SCHEMA_VERSION` in `src/eviseal/core/constants.py`.
