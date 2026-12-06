"""Case database: SQLAlchemy base class, engine and sessions.

The backend uses the SQLAlchemy ORM so the same code runs on SQLite (tests and
local development), PostgreSQL (Docker) and MySQL. CI runs the database tests on
all three. Write queries with the ORM or SQLAlchemy expressions only; never
build SQL by joining strings, which is how SQL injection happens.

Schema changes go through Alembic migrations in migrations/ (docs/setup.md).

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (storage), docs/decisions.md (D4, D11)
"""
