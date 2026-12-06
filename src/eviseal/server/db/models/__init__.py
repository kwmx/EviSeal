"""ORM models for the case database, one module per area.

Alembic imports this package to discover every table, so each new model module
must be imported below once it exists. Modules and their owners (identity,
cases, custody, uploads, evidence and requests exist; the rest are planned):

    identity.py   users, password hashes, sessions, roles      Faisal, FAI-3
    cases.py      cases and team assignments                   Faisal, FAI-3
    uploads.py    resumable upload sessions                    Faisal, FAI-4
    evidence.py   items, versions, certificates, inventories   Adel, ADL-2/ADL-3
    requests.py   access requests, decisions, signed grants    Faisal, FAI-5
    custody.py    signed custody entries and checkpoints       Faisal, FAI-2
    transfers.py  exports, manifests, release attempts         Faisal, FAI-8

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (storage)
"""

from eviseal.server.db.models import cases, custody, evidence, identity, requests, uploads

__all__ = ["cases", "custody", "evidence", "identity", "requests", "uploads"]
