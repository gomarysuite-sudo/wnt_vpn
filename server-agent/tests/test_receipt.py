"""Agent receipt signing tests use generated test keys and do not touch VPN."""
import base64
import json
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, VerifiedRemoval, canonical
from wnt_agent.receipt import sign_live_removal_receipt, read_private_key, write_new_receipt


NOW = 2_000_000_000


@pytest.fixture
def signer():
    k = Ed25519PrivateKey.generate()
    return k, k.private_bytes(serialization.Encoding.PEM,
                               serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())


@pytest.fixture
def job():
    return VerifiedRemoval(str(uuid4()), str(uuid4()), 2, base64.b64encode(b"\x17" * 32).decode("ascii"), NOW + 120)


def _result(job, status="removed_from_live_interface"):
    return {"intent_id": job.intent_id, "revision": job.revision, "status": status}


def test_signed_receipt_attests_live_result(job, signer):
    priv, pem = signer
    blob = sign_live_removal_receipt(job, _result(job), pem, now=NOW)
    message = json.loads(blob)
    priv.public_key().verify(
        __import__("base64").b64decode(message["signature"]), canonical(message["payload"]))
    assert message["payload"]["server_id"] == job.server_id
    assert message["payload"]["kind"] == "live_peer_removal_receipt"
    assert message["payload"]["status"] == "removed_from_live_interface"
    assert message["payload"]["expires_at"] == NOW + 300


@pytest.mark.parametrize("bad", [
    "validated_only", "already_applied_locally", "error", "rejected",
])
def test_never_attest_dry_run_or_failure(job, signer, bad):
    with pytest.raises(AgentError):
        sign_live_removal_receipt(job, _result(job, bad), signer[1], now=NOW)


def test_wrong_intent_revision_and_expiry(job, signer):
    with pytest.raises(AgentError):
        sign_live_removal_receipt(job, {**_result(job), "revision": 3}, signer[1], now=NOW)
    with pytest.raises(AgentError):
        sign_live_removal_receipt(job, {**_result(job), "intent_id": str(uuid4())}, signer[1], now=NOW)
    with pytest.raises(AgentError):
        sign_live_removal_receipt(job, _result(job), signer[1], now=NOW + 121)
    with pytest.raises(AgentError):
        sign_live_removal_receipt(job, _result(job), b"bad private key", now=NOW)


def test_receipt_key_permissions_and_non_overwrite(job, signer, tmp_path):
    path = tmp_path / "receipt-key.pem"
    path.write_bytes(signer[1])
    os.chmod(path, 0o600)
    assert read_private_key(path) == signer[1]
    os.chmod(path, 0o644)
    with pytest.raises(AgentError):
        read_private_key(path)
    os.chmod(path, 0o600)
    symlink = tmp_path / "receipt-link.pem"
    symlink.symlink_to(path)
    with pytest.raises(AgentError):
        read_private_key(symlink)

    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    receipt = folder / "result.json"
    blob = sign_live_removal_receipt(job, _result(job), signer[1], now=NOW)
    write_new_receipt(receipt, blob)
    assert receipt.read_bytes() == blob
    assert receipt.stat().st_mode & 0o777 == 0o600
    with pytest.raises(AgentError):
        write_new_receipt(receipt, b"tampered")
    os.chmod(folder, 0o755)
    with pytest.raises(AgentError):
        write_new_receipt(folder / "bad.json", blob)
