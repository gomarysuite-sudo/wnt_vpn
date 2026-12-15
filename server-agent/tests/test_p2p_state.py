import base64
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, LocalInterface, canonical
from wnt_agent.p2p_plan import P2P_MARK
from wnt_agent.p2p_policy import DOMAIN
from wnt_agent.p2p_state import initialize_state, read_desired, accept_policy


pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX private storage required")


def test_durable_revision_and_isolation(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / "p2p.sqlite"
    sid, other = str(uuid4()), str(uuid4())
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    local = {sid: LocalInterface("wg0", "/usr/bin/wg"),
             other: LocalInterface("awg0", "/usr/bin/awg")}

    def accept(rev, block, server=sid, ready=True):
        payload = dict(version=1, action="p2p-policy", server_id=server,
                       revision=rev, block_p2p=block, issued_at=100, expires_at=220)
        blob = canonical(dict(payload=payload, signature=base64.b64encode(
            key.sign(DOMAIN + canonical(payload))).decode("ascii")))
        return accept_policy(path, blob, pub, expected_server_id=server,
                             local_policy=local, reserved_mark=P2P_MARK,
                             classifier_ready=ready, now=110)

    with pytest.raises(AgentError):
        accept(2, True)
    assert not path.exists()
    initialize_state(path)
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(AgentError):
        initialize_state(path)
    assert read_desired(path, sid) is None
    assert accept(2, True).block_p2p
    assert read_desired(path, sid) == (2, True)
    assert accept(2, True).revision == 2
    for rev, flag in ((1, False), (2, False)):
        with pytest.raises(AgentError):
            accept(rev, flag)
    assert read_desired(path, sid) == (2, True)
    assert not accept(3, False).block_p2p
    with pytest.raises(AgentError):
        accept(4, True, ready=False)
    assert read_desired(path, sid) == (3, False)
    assert accept(1, True, other).revision == 1
    assert read_desired(path, other) == (1, True)
    assert read_desired(path, sid) == (3, False)
    path.chmod(0o644)
    with pytest.raises(AgentError):
        read_desired(path, sid)
    path.chmod(0o600)
    path.unlink()
    with pytest.raises(AgentError):
        accept(1, False)
    assert not path.exists()


def test_refuse_symlink_and_hardlink(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / "p2p.sqlite"
    initialize_state(path)
    alias = tmp_path / "alias.sqlite"
    alias.symlink_to(path)
    with pytest.raises(AgentError):
        read_desired(alias, str(uuid4()))
    alias.unlink()
    os.link(path, alias)
    with pytest.raises(AgentError):
        read_desired(path, str(uuid4()))
