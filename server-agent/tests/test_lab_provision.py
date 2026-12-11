import base64
import json
import time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, canonical
from wnt_agent.lab_provision import apply_add, verify_add


@pytest.fixture
def signed_job():
    signer = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    payload = {"version": 1, "intent_id": str(uuid4()), "server_id": str(uuid4()),
               "revision": 1, "action": "add",
               "public_key": base64.b64encode(b"\x01" * 32).decode(),
               "allowed_ip": "198.51.100.2/32", "expires_at": now + 120}

    def sign(value):
        return json.dumps({"payload": value, "signature": base64.b64encode(
            signer.sign(canonical(value))).decode()}).encode()

    return payload, sign, public, now


def test_validate_without_mutation(signed_job, tmp_path):
    payload, sign, public, now = signed_job
    ledger = tmp_path / "removals.sqlite"
    assert verify_add(sign(payload), public, payload["server_id"], now=now) == payload
    assert apply_add(sign(payload), public, payload["server_id"], ledger) == "validated_only"
    assert not ledger.exists()


def test_reject_signed_but_unauthorized_fields(signed_job):
    payload, sign, public, now = signed_job
    for changes in ({"version": True}, {"revision": 2}, {"action": "remove"},
                    {"allowed_ip": "0.0.0.0/0"}, {"server_id": str(uuid4())},
                    {"endpoint": "192.0.2.1:51820"}, {"expires_at": now - 1},
                    {"expires_at": now + 301}, {"intent_id": "invalid"},
                    {"public_key": base64.b64encode(bytes(32)).decode()}):
        with pytest.raises(AgentError):
            verify_add(sign({**payload, **changes}), public, payload["server_id"], now=now)


def test_tampering_and_wrong_signer(signed_job):
    payload, sign, public, now = signed_job
    envelope = json.loads(sign(payload))
    envelope["payload"]["intent_id"] = str(uuid4())
    with pytest.raises(AgentError):
        verify_add(json.dumps(envelope).encode(), public, payload["server_id"], now=now)
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(AgentError):
        verify_add(sign(payload), wrong, payload["server_id"], now=now)


def test_execute_requires_explicit_lab_environment(signed_job, monkeypatch, tmp_path):
    payload, sign, public, _ = signed_job
    monkeypatch.delenv("WNT_TRAFFIC_LAB", raising=False)
    with pytest.raises(AgentError, match="Disposable traffic namespace"):
        apply_add(sign(payload), public, payload["server_id"],
                  tmp_path / "removals.sqlite", execute=True)
