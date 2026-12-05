"""Alembic migration environment for the case database.

Reads the database URL from eviSeal's settings (EVISEAL_DATABASE_URL) and
compares against every model registered on eviseal.server.db.base.Base. Batch
mode is on so SQLite can apply column and constraint changes, which it cannot do
with plain ALTER TABLE.

Batch mode rebuilds a SQLite table by copying it and dropping the original. With
foreign keys enforced, that drop would delete or block rows in other tables, so
foreign keys are switched off on the migration connection only. The app's own
connections keep them on (eviseal.server.db.session).

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md (database migrations)
"""

from logging.config import fileConfig
from typing import Any

from alembic import context
from alembic.autogenerate.api import AutogenContext

import eviseal.server.db.models  # noqa: F401  Registers every table on Base.metadata.
from eviseal.server.config import get_settings
from eviseal.server.db.base import Base, UtcDateTime
from eviseal.server.db.session import create_db_engine

target_metadata = Base.metadata


def render_item(type_: str, obj: Any, autogen_context: AutogenContext) -> str | bool:
    """Write UtcDateTime columns as plain sa.DateTime() in new migrations.

    The stored column is an ordinary timestamp; UtcDateTime only converts values
    in Python. Rendering the plain type keeps migrations free of app imports, so
    an old migration still runs after the app code changes.
    """
    if type_ == "type" and isinstance(obj, UtcDateTime):
        return "sa.DateTime()"
    return False


# Use the logging levels from alembic.ini, but keep the app's existing loggers.
if context.config.config_file_name is not None:
    fileConfig(context.config.config_file_name, disable_existing_loggers=False)


def run_migrations_offline() -> None:
    """Write migration SQL to stdout without connecting to a database."""
    context.configure(
        url=get_settings().database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
        render_item=render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Connect to the configured database and apply migrations."""
    engine = create_db_engine(get_settings())
    with engine.connect() as connection:
        if connection.dialect.name == "sqlite":
            # Must run outside a transaction; SQLite ignores it inside one.
            connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
            connection.commit()
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
            render_item=render_item,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
