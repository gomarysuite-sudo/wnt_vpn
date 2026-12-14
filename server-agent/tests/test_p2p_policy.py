import base64
import json
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, LocalInterface, canonical
from wnt_agent.p2p_plan import P2P_MARK
from wnt_agent.p2p_policy import DOMAIN, verify_policy, prepare_signed_plan


def test_signed_p2p_policy_and_revision():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    sid = str(uuid4())
    payload = dict(version=1, action="p2p-policy", server_id=sid,
                   revision=2, block_p2p=True, issued_at=100, expires_at=220)

    def signed(p, domain=DOMAIN):
        return canonical(dict(payload=p, signature=base64.b64encode(key.sign(domain + canonical(p))).decode("ascii")))

    blob = signed(payload)
    args = dict(expected_server_id=sid, now=110)
    assert verify_policy(blob, pub, **args).block_p2p is True
    plan_args = dict(**args, local_policy={sid: LocalInterface("wg0", "/usr/bin/wg")},
                     reserved_mark=P2P_MARK, classifier_ready=True)
    assert prepare_signed_plan(blob, pub, previous=(1, False), **plan_args).revision == 2
    assert prepare_signed_plan(blob, pub, previous=(2, True), **plan_args).revision == 2
    for previous in ((3, True), (2, False), (True, True)):
        with pytest.raises(AgentError):
            prepare_signed_plan(blob, pub, previous=previous, **plan_args)
    for changes in (dict(server_id=str(uuid4())), dict(revision=True),
                    dict(block_p2p=1), dict(expires_at=110), dict(expires_at=401),
                    dict(issued_at=111), dict(action="remove")):
        with pytest.raises(AgentError):
            verify_policy(signed(dict(payload, **changes)), pub, **args)
    with pytest.raises(AgentError):
        verify_policy(signed(payload, b""), pub, **args)
    tampered = json.loads(blob)
    tampered["payload"]["block_p2p"] = False
    with pytest.raises(AgentError):
        verify_policy(canonical(tampered), pub, **args)
