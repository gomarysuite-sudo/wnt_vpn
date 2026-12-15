"""Opt-in real kernel test; run only inside a fresh disposable net namespace."""
import base64
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, LocalInterface, canonical
from wnt_agent.p2p_plan import P2P_MARK
from wnt_agent.p2p_policy import DOMAIN
from wnt_agent.p2p_state import initialize_state, accept_policy
from wnt_agent import p2p_nft_lab as lab


@pytest.mark.skipif(os.environ.get("WNT_P2P_NFT_LAB") != "1",
                    reason="explicit isolated kernel lab only")
def test_real_nft_allow_block_allow(tmp_path):
    lab.require_lab()
    assert lab._inventory() == set()
    tmp_path.chmod(0o700)
    path = tmp_path / "p2p.sqlite"
    initialize_state(path)
    sid = str(uuid4())
    local = {sid: LocalInterface("wg0", "/usr/bin/wg")}
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    args = dict(reserved_mark=P2P_MARK, classifier_ready=True)

    def accept(revision, block):
        payload = dict(version=1, action="p2p-policy", server_id=sid,
                       revision=revision, block_p2p=block, issued_at=100, expires_at=220)
        blob = canonical(dict(payload=payload, signature=base64.b64encode(
            key.sign(DOMAIN + canonical(payload))).decode("ascii")))
        return accept_policy(path, blob, pub, expected_server_id=sid,
                             local_policy=local, now=110, **args)

    previous = None
    for revision, block in ((1, False), (2, True), (3, False)):
        plan = accept(revision, block)
        result = lab.apply_lab(path, sid, local, previous_owned=previous, **args)
        assert result["status"] == "syntax_checked_only"
        if previous is None:
            assert lab._inventory() == set()
        result = lab.apply_lab(path, sid, local, previous_owned=previous,
                               execute=True, **args)
        assert result == {"revision": revision, "status": "lab_rule_shape_verified"}
        assert lab._inventory() == {("inet", plan.table)}
        previous = (revision, block)
    with pytest.raises(AgentError):
        accept(2, True)
    # Namespace destruction owns cleanup; never flush the host ruleset.
