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
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_node_identities"
    finally:
        engine.dispose()
    # Security policy: downgrade must not discard pending peer removals.
    import pytest
    with pytest.raises(RuntimeError, match="pinned VPS identities"):
        command.downgrade(config, "base")
    engine = create_engine(url)
    try:
        from sqlalchemy import text
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_node_identities"
        assert set(Base.metadata.tables) <= set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_mfa_migration_incremental(monkeypatch, tmp_path):
    from sqlalchemy import text
    url = "sqlite:///" + str(tmp_path / "legacy.sqlite")
    monkeypatch.setenv("WNT_DATABASE_URL", url)
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "0001_baseline")
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO users (id, username, password_hash, role, enabled) VALUES ('u1', 'legacy', 'hash', 'admin', 1)"))
    finally:
        engine.dispose()
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT totp_secret, totp_last_step FROM users WHERE id='u1'")).one()
            assert row == (None, -1)
    finally:
        engine.dispose()


def test_peer_intent_migration_from_mfa(monkeypatch, tmp_path):
    from sqlalchemy import text
    url = "sqlite:///" + str(tmp_path / "intents-migration.sqlite")
    monkeypatch.setenv("WNT_DATABASE_URL", url)
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "0002_admin_mfa")
    engine = create_engine(url)
    try:
        assert "peer_intents" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        assert "peer_intents" in inspector.get_table_names()
        assert {index["name"] for index in inspector.get_indexes("peer_intents")} >= {
            "ix_peer_intents_device_id", "ix_peer_intents_server_id"}
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_node_identities"
    finally:
        engine.dispose()


def test_agent_receipt_migration_from_peer_intents(monkeypatch, tmp_path):
    from sqlalchemy import text
    url = "sqlite:///" + str(tmp_path / "receipt-migration.sqlite")
    monkeypatch.setenv("WNT_DATABASE_URL", url)
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "0003_peer_intents")
    engine = create_engine(url)
    try:
        assert "agent_receipts" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        assert "agent_receipts" in inspect(engine).get_table_names()
        assert "ix_agent_receipts_server_id" in {
            x["name"] for x in inspect(engine).get_indexes("agent_receipts")}
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_node_identities"
    finally:
        engine.dispose()


def test_node_identity_migration_from_receipts(monkeypatch, tmp_path):
    from sqlalchemy import text
    url = "sqlite:///" + str(tmp_path / "node-identity-migration.sqlite")
    monkeypatch.setenv("WNT_DATABASE_URL", url)
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "0004_agent_receipts")
    engine = create_engine(url)
    try:
        assert "node_identities" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        assert "node_identities" in inspect(engine).get_table_names()
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005_node_identities"
    finally:
        engine.dispose()
