"""Signed VPS observation tests: local SQLite, fake tunnel, generated test keys."""
import base64
import hashlib
import json
import subprocess
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from wnt_agent.core import LocalInterface, VerifiedRemoval, apply_removal
from wnt_agent.receipt import sign_live_removal_receipt
from wnt_control.agent_receipts import ReceiptError, import_signed_receipt, verify_receipt
from wnt_control.db import AgentReceipt, Base, Database, Device, PeerIntent, Server, User


NOW = 2_000_000_000


@pytest.fixture
def env(tmp_path):
    db = Database("sqlite:///" + str(tmp_path / "receipt-control.db"))
    db.initialize()
    user_id, device_id, server_id, intent_id = (str(uuid4()) for _ in range(4))
    key = base64.b64encode(b"\x31" * 32).decode()
    with db.session.begin() as s:
        s.add(User(id=user_id, username="signed-receipt-user", password_hash="not-real", role="user"))
        s.flush()
        s.add(Server(id=server_id, name="VPS Test", region="DE", endpoint="192.0.2.3",
                     port=51820, protocol="amneziawg"))
        s.add(Device(id=device_id, user_id=user_id, platform="linux"))
        s.flush()
        s.add(PeerIntent(id=intent_id, server_id=server_id, device_id=device_id,
                         public_key=key, revision=2, desired_action="remove"))
    signing = Ed25519PrivateKey.generate()
    private_pem = signing.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    public_pem = signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    job = VerifiedRemoval(intent_id, server_id, 2, key, NOW + 100)
    yield db, job, private_pem, public_pem, tmp_path
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()


def signed(env, *, result_status="removed_from_live_interface", observed=NOW):
    _, job, private_pem, _, _ = env
    result = {"intent_id": job.intent_id, "revision": job.revision,
              "status": result_status}
    return sign_live_removal_receipt(job, result, private_pem, now=observed)


def test_fake_live_removal_then_signed_receipt_import(env):
    db, job, private_pem, public_pem, tmp_path = env
    peers = {job.public_key}
    def fake_wg(args, **kw):
        assert kw["shell"] is False
        if args[1] == "show":
            return subprocess.CompletedProcess(args, 0, stdout="\n".join(sorted(peers)))
        assert args == ["/usr/bin/awg", "set", "awg0", "peer", job.public_key, "remove"]
        peers.discard(job.public_key)
        return subprocess.CompletedProcess(args, 0, stdout="")

    result = apply_removal(
        job, {job.server_id: LocalInterface("awg0", "/usr/bin/awg")},
        tmp_path / "state.db", execute=True, runner=fake_wg, now=NOW)
    assert result["status"] == "removed_from_live_interface"
    receipt = sign_live_removal_receipt(job, result, private_pem, now=NOW)
    imported = import_signed_receipt(db, receipt, public_pem, job.server_id, now=NOW)
    assert imported["status"] == "live_removal_observed_only"
    assert imported["result_status"] == result["status"]
    with db.session() as s:
        recorded = s.get(AgentReceipt, (job.intent_id, job.revision))
        assert recorded.receipt_sha256 == hashlib.sha256(receipt).hexdigest()
        assert s.get(PeerIntent, job.intent_id).desired_action == "remove"
    with pytest.raises(ReceiptError, match="already imported"):
        import_signed_receipt(db, receipt, public_pem, job.server_id, now=NOW)


def test_different_node_or_key_rejected(env):
    db, job, _, public_pem, _ = env
    blob = signed(env)
    with pytest.raises(ReceiptError, match="another node"):
        import_signed_receipt(db, blob, public_pem, str(uuid4()), now=NOW)
    other = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ReceiptError, match="signature invalid"):
        import_signed_receipt(db, blob, other, job.server_id, now=NOW)


def test_tamper_status_and_identity_rejected(env):
    db, job, _, public_pem, _ = env
    blob = signed(env)
    for field, value in (("status", "validated_only"), ("server_id", str(uuid4())),
                         ("public_key", base64.b64encode(b"\x41" * 32).decode()),
                         ("revision", 19)):
        changed = json.loads(blob)
        changed["payload"][field] = value
        with pytest.raises(ReceiptError, match="signature invalid"):
            import_signed_receipt(db, json.dumps(changed).encode(), public_pem, job.server_id, now=NOW)
    with pytest.raises(ReceiptError, match="Duplicate"):
        verify_receipt(b'{"payload":{},"payload":{},"signature":"foo"}', public_pem,
                       job.server_id, now=NOW)
    with pytest.raises(ReceiptError):
        verify_receipt(b'{"a":NaN}', public_pem, job.server_id, now=NOW)


def test_current_intent_must_still_require_removal(env):
    db, job, _, public_pem, _ = env
    blob = signed(env)
    with db.session.begin() as s:
        s.get(PeerIntent, job.intent_id).desired_action = "add"
    with pytest.raises(ReceiptError, match="stale"):
        import_signed_receipt(db, blob, public_pem, job.server_id, now=NOW)
    with db.session.begin() as s:
        intent = s.get(PeerIntent, job.intent_id)
        intent.desired_action = "remove"
        intent.revision = 3
    with pytest.raises(ReceiptError, match="stale"):
        import_signed_receipt(db, blob, public_pem, job.server_id, now=NOW)


def test_receipt_expiry_and_future_rejected(env):
    _, job, _, pub, _ = env
    receipt = signed(env)
    with pytest.raises(ReceiptError, match="expired"):
        verify_receipt(receipt, pub, job.server_id, now=NOW + 301)
    with pytest.raises(ReceiptError, match="expired"):
        verify_receipt(receipt, pub, job.server_id, now=NOW - 31)


def test_schema_and_dry_run_not_attested(env):
    _, job, _, pub, _ = env
    receipt = signed(env, result_status="already_absent_from_live_interface")
    assert verify_receipt(receipt, pub, job.server_id, now=NOW)["status"] == "already_absent_from_live_interface"
    with pytest.raises(Exception):
        signed(env, result_status="validated_only")
    malformed = json.loads(receipt)
    malformed["payload"]["extra"] = "value"
    with pytest.raises(ReceiptError):
        verify_receipt(json.dumps(malformed).encode(), pub, job.server_id, now=NOW)


def test_admin_receipt_view_requires_mfa(env):
    from wnt_control.app import create_app
    from fastapi.testclient import TestClient
    from cryptography.fernet import Fernet
    db, _, _, _, _ = env
    app = create_app(str(db.engine.url), rate_limit_key=b"T" * 32, mfa_key=Fernet.generate_key())
    with TestClient(app) as c:
        assert c.get("/v1/admin/peer-receipts").status_code == 401
