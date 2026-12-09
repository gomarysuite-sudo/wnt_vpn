"""Offline export tests run against temporary databases and locally generated keys."""
import base64
import os
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_control.agent_export import (
    ExportError, read_private_key, sign_pending_removal, write_new_job,
)
from wnt_control.db import Base, Database, Device, PeerIntent, Server, User

NOW = 2_000_000_000


@pytest.fixture
def env(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'export-test.db'}")
    db.initialize()
    user_id, device_id, server_id, intent_id = (str(uuid4()) for _ in range(4))
    public_key = base64.b64encode(b"\x33" * 32).decode()
    with db.session.begin() as s:
        s.add(User(id=user_id, username="peer-owner", password_hash="dummy", role="user"))
        s.flush()
        s.add(Server(id=server_id, name="Test", region="DE", endpoint="192.0.2.1",
                     port=51820, protocol="amneziawg"))
        s.add(Device(id=device_id, user_id=user_id, platform="linux"))
        s.flush()
        s.add(PeerIntent(id=intent_id, device_id=device_id, server_id=server_id,
                         public_key=public_key, desired_action="remove", revision=2))
    yield db, intent_id, server_id, public_key, tmp_path
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()


@pytest.fixture
def signing_key():
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private, public


def test_signed_removal_is_agent_compatible(env, signing_key):
    from wnt_agent.core import verify_job
    db, intent_id, server_id, key, _ = env
    private, public = signing_key
    signed = sign_pending_removal(db, intent_id, private, timestamp=NOW, ttl=120)
    verified = verify_job(signed, public, now=NOW)
    assert (verified.intent_id, verified.server_id, verified.revision, verified.public_key) == (
        intent_id, server_id, 2, key
    )


def test_deny_signing_add_or_missing_intent(env, signing_key):
    db, intent_id, _, _, _ = env
    private, _ = signing_key
    with pytest.raises(ExportError):
        sign_pending_removal(db, str(uuid4()), private, timestamp=NOW)
    with db.session.begin() as s:
        s.get(PeerIntent, intent_id).desired_action = "add"
    with pytest.raises(ExportError, match="not pending"):
        sign_pending_removal(db, intent_id, private, timestamp=NOW)


@pytest.mark.parametrize("ttl", [0, -1, 301, True, 1.0, "20"])
def test_invalid_ttl(env, signing_key, ttl):
    db, intent_id, _, _, _ = env
    with pytest.raises(ExportError, match="lifetime"):
        sign_pending_removal(db, intent_id, signing_key[0], timestamp=NOW, ttl=ttl)


def test_wrong_key_and_invalid_id(env, signing_key):
    db, intent_id, _, _, _ = env
    with pytest.raises(ExportError):
        sign_pending_removal(db, intent_id, b"not pem", timestamp=NOW)
    with pytest.raises(ExportError):
        sign_pending_removal(db, "not-uuid", signing_key[0], timestamp=NOW)


def test_key_file_modes_and_symlinks(env, signing_key):
    _, _, _, _, tmp_path = env
    p = tmp_path / "signing.pem"
    p.write_bytes(signing_key[0])
    os.chmod(p, 0o600)
    assert read_private_key(p) == signing_key[0]
    os.chmod(p, 0o644)
    with pytest.raises(ExportError, match="permissions"):
        read_private_key(p)
    os.chmod(p, 0o600)
    link = tmp_path / "link.pem"
    link.symlink_to(p)
    with pytest.raises(ExportError):
        read_private_key(link)


def test_new_job_not_overwritten(env, signing_key):
    db, intent_id, _, _, tmp_path = env
    private, _ = signing_key
    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)
    job = sign_pending_removal(db, intent_id, private, timestamp=NOW)
    dest = folder / "job.json"
    write_new_job(dest, job)
    assert dest.read_bytes() == job
    assert (dest.stat().st_mode & 0o777) == 0o600
    with pytest.raises(ExportError):
        write_new_job(dest, b"malicious")
    assert dest.read_bytes() == job
    os.chmod(folder, 0o755)
    with pytest.raises(ExportError, match="directory permissions"):
        write_new_job(folder / "other.json", job)
