"""Migration tests never target the shared test database or existing user data."""
import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from wnt_control.db import Base

ROOT = Path(__file__).resolve().parents[1]

def test_fresh_migration_matches_models(monkeypatch, tmp_path):
    url = "sqlite:///" + str(tmp_path / "alembic-test.sqlite")
    monkeypatch.setenv("WNT_DATABASE_URL", url)
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        assert set(Base.metadata.tables) <= set(inspector.get_table_names())
        assert inspector.get_foreign_keys("server_grants")
        assert "ix_rate_buckets_expires_at" in {i["name"] for i in inspector.get_indexes("rate_buckets")}
        with engine.connect() as conn:
            from sqlalchemy import text
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0002_admin_mfa"
    finally:
        engine.dispose()
    command.downgrade(config, "base")
    engine = create_engine(url)
    try:
        assert not (set(Base.metadata.tables) & set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()
