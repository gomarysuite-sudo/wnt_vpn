"""Database migrations require an explicit URL; no embedded credentials."""
import os

from alembic import context
from sqlalchemy import create_engine, pool

from wnt_control.db import Base

config = context.config
target_metadata = Base.metadata

def run_migrations_offline():
    url = os.environ["WNT_DATABASE_URL"]
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online():
    url = os.environ["WNT_DATABASE_URL"]
    engine = create_engine(url, poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
