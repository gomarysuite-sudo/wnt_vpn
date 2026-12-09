"""VPS identity pinning and signed receipt imports use disposable test keys only."""
import base64
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import VerifiedRemoval
from wnt_agent.receipt import sign_live_removal_receipt
from wnt_control.agent_receipts import ReceiptError
from wnt_control.db import Base, Database, Device, NodeIdentity, PeerIntent, Server, User
from wnt_control.node_identity import (
    NodeIdentityError, enroll_node_identity, import_with_pinned_identity,
)

NOW = 2_000_000_000


@pytest.fixture
def env(tmp_path):
    db = Database("sqlite:///" + str(tmp_path / "nodes.db"))
    db.initialize()
    user_id, device_id, server_id, intent_id, other_id = (str(uuid4()) for _ in range(5))
    peer_key = base64.b64encode(b"\x24" * 32).decode()
    with db.session.begin() as s:
        s.add(User(id=user_id, username="node-test-user", password_hash="dummy", role="user"))
        s.flush()
        s.add(Server(id=server_id, name="VPS A", region="FR", endpoint="192.0.2.4",
                     port=51820, protocol="amneziawg"))
        s.add(Server(id=other_id, name="VPS B", region="DE", endpoint="192.0.2.5",
                     port=51820, protocol="wireguard"))
        s.add(Device(id=device_id, user_id=user_id, platform="android"))
        s.flush()
        s.add(PeerIntent(id=intent_id, server_id=server_id, device_id=device_id,
                         public_key=peer_key, revision=2, desired_action="remove"))
    signing = Ed25519PrivateKey.generate()
    private_pem = signing.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    public_pem = signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    job = VerifiedRemoval(intent_id, server_id, 2, peer_key, NOW + 100)
    yield db, job, other_id, private_pem, public_pem
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()


def test_enroll_and_import_pinned_vps_receipt(env):
    db, job, _, private_pem, public_pem = env
    enrollment = enroll_node_identity(db, job.server_id, public_pem)
    assert enrollment["server_id"] == job.server_id
    assert len(enrollment["fingerprint"]) == 64
    result = {"intent_id": job.intent_id, "revision": 2,
              "status": "removed_from_live_interface"}
    signed = sign_live_removal_receipt(job, result, private_pem, now=NOW)
    stored = import_with_pinned_identity(db, signed, job.server_id, now=NOW)
    assert stored["status"] == "live_removal_observed_only"
    with db.session() as s:
        identity = s.get(NodeIdentity, job.server_id)
        assert identity.fingerprint == enrollment["fingerprint"]
        assert "BEGIN" in identity.public_key_pem
    with pytest.raises(ReceiptError, match="already imported"):
        import_with_pinned_identity(db, signed, job.server_id, now=NOW)


def test_refuse_unpinned_disabled_and_wrong_server(env):
    db, job, other_id, private_pem, public_pem = env
    signed = sign_live_removal_receipt(
        job, {"intent_id": job.intent_id, "revision": job.revision,
              "status": "already_absent_from_live_interface"}, private_pem, now=NOW)
    with pytest.raises(ReceiptError, match="not registered"):
        import_with_pinned_identity(db, signed, job.server_id, now=NOW)
    enroll_node_identity(db, job.server_id, public_pem)
    with pytest.raises(ReceiptError, match="not registered"):
        import_with_pinned_identity(db, signed, other_id, now=NOW)
    with db.session.begin() as s:
        s.get(NodeIdentity, job.server_id).enabled = False
    with pytest.raises(ReceiptError, match="not registered"):
        import_with_pinned_identity(db, signed, job.server_id, now=NOW)


def test_reject_duplicate_and_cross_server_key_binding(env):
    db, job, other_id, _, public_pem = env
    enroll_node_identity(db, job.server_id, public_pem)
    with pytest.raises(NodeIdentityError, match="already pinned"):
        enroll_node_identity(db, job.server_id, public_pem)
    with pytest.raises(NodeIdentityError, match="already pinned"):
        enroll_node_identity(db, other_id, public_pem)
    other_public = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert enroll_node_identity(db, other_id, other_public)["enabled"] is True


@pytest.mark.parametrize("bad", [
    b"not pem",
    b"",
    b"-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----",
])
def test_bad_public_keys_never_registered(env, bad):
    db, job, _, _, _ = env
    with pytest.raises(NodeIdentityError):
        enroll_node_identity(db, job.server_id, bad)
    with db.session() as s:
        assert s.get(NodeIdentity, job.server_id) is None


def test_bad_server_id_never_registered(env):
    db, _, _, _, public_pem = env
    with pytest.raises(NodeIdentityError, match="identifier"):
        enroll_node_identity(db, "not-a-server-id", public_pem)


def test_wrong_signer_cannot_use_pinned_node_identity(env):
    db, job, _, _, pinned_pem = env
    enroll_node_identity(db, job.server_id, pinned_pem)
    attacker = Ed25519PrivateKey.generate()
    attacker_pem = attacker.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    fake_receipt = sign_live_removal_receipt(
        job, {"intent_id": job.intent_id, "revision": job.revision,
              "status": "removed_from_live_interface"}, attacker_pem, now=NOW)
    with pytest.raises(ReceiptError, match="signature invalid"):
        import_with_pinned_identity(db, fake_receipt, job.server_id, now=NOW)
