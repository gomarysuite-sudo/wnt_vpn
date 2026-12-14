import json
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_control.db import Database, Server
from wnt_control.agent_export import ExportError
from wnt_control.p2p_export import sign_p2p_policy
from wnt_agent.p2p_policy import verify_policy


def test_export_reads_persisted_policy(tmp_path):
    db = Database("sqlite:///" + str(tmp_path / "p2p.sqlite"))
    db.initialize()
    sid = str(uuid4())
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    try:
        with db.session.begin() as s:
            s.add(Server(id=sid, name="Lab", region="DE", endpoint="192.0.2.1",
                         port=51820, protocol="wireguard", enabled=True,
                         block_p2p=True, p2p_revision=7))
        blob = sign_p2p_policy(db, sid, private, timestamp=100)
        policy = verify_policy(blob, public, expected_server_id=sid, now=101)
        assert (policy.revision, policy.block_p2p) == (7, True)
        assert json.loads(blob)["payload"]["expires_at"] == 220
        with db.session.begin() as s:
            row = s.get(Server, sid)
            row.block_p2p = False
            row.p2p_revision = 8
        policy = verify_policy(sign_p2p_policy(db, sid, private, timestamp=101), public,
                               expected_server_id=sid, now=102)
        assert (policy.revision, policy.block_p2p) == (8, False)
        with pytest.raises(ExportError):
            sign_p2p_policy(db, str(uuid4()), private, timestamp=100)
        with db.session.begin() as s:
            s.get(Server, sid).enabled = False
        with pytest.raises(ExportError):
            sign_p2p_policy(db, sid, private, timestamp=100)
    finally:
        db.engine.dispose()
