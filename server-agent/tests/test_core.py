import base64
import json
import sqlite3
import subprocess
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import (
    AgentError, LocalInterface, apply_removal, canonical, load_json,
    load_policy, verify_job,
)

SERVER = str(uuid4())
INTENT = str(uuid4())
PEER = base64.b64encode(b"\x17" * 32).decode()
NOW = 2_000_000_000
POLICY = {SERVER: LocalInterface("awg0", "/usr/bin/awg")}


@pytest.fixture
def signer():
    return Ed25519PrivateKey.generate()


def signed(signer, **changes):
    payload = {
        "version": 1, "intent_id": INTENT, "server_id": SERVER,
        "revision": 2, "action": "remove", "public_key": PEER,
        "expires_at": NOW + 100,
    }
    payload.update(changes)
    signature = signer.sign(canonical(payload))
    envelope = {"payload": payload, "signature": base64.b64encode(signature).decode()}
    return json.dumps(envelope).encode()


def pubkey(signer):
    return signer.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


class FakeRunner:
    def __init__(self, peers=None, fail=False, persist=False):
        self.peers = set(peers or [])
        self.calls = []
        self.fail = fail
        self.persist = persist

    def __call__(self, args, **kw):
        assert kw["shell"] is False
        assert kw["stdin"] is subprocess.DEVNULL
        assert kw["timeout"] == 8
        self.calls.append(args)
        if self.fail:
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="SECRET ERROR")
        if args[1] == "show":
            assert args == ["/usr/bin/awg", "show", "awg0", "peers"]
            return subprocess.CompletedProcess(args, 0, stdout="\n".join(sorted(self.peers)))
        assert args == ["/usr/bin/awg", "set", "awg0", "peer", PEER, "remove"]
        if not self.persist:
            self.peers.discard(PEER)
        return subprocess.CompletedProcess(args, 0, stdout="")


def test_verification_and_dry_run(signer, tmp_path):
    job = verify_job(signed(signer), pubkey(signer), now=NOW)
    runner = FakeRunner({PEER})
    result = apply_removal(job, POLICY, tmp_path / "state.db", now=NOW, runner=runner)
    assert result["status"] == "validated_only"
    assert not runner.calls
    assert not (tmp_path / "state.db").exists()


@pytest.mark.parametrize("bad", [
    {"action": "add"},
    {"revision": True},
    {"revision": 0},
    {"expires_at": NOW + 301},
    {"expires_at": NOW - 1},
    {"public_key": "A" * 44},
    {"public_key": base64.b64encode(b"\x00" * 32).decode()},
    {"extra": "arbitrary"},
])
def test_reject_bad_signed_payload(signer, bad):
    with pytest.raises(AgentError):
        verify_job(signed(signer, **bad), pubkey(signer), now=NOW)


def test_reject_tampering_wrong_signer_and_duplicate_fields(signer):
    raw = signed(signer)
    payload = json.loads(raw)
    payload["payload"]["action"] = "add"
    with pytest.raises(AgentError, match="signature"):
        verify_job(json.dumps(payload).encode(), pubkey(signer), now=NOW)
    with pytest.raises(AgentError, match="signature"):
        verify_job(raw, pubkey(Ed25519PrivateKey.generate()), now=NOW)
    with pytest.raises(AgentError, match="Duplicate JSON"):
        load_json(b'{"a":1,"a":2}')
    with pytest.raises(AgentError):
        load_json(b'{"a":NaN}')


def test_local_policy_is_allowlisted():
    policy = load_policy(json.dumps({
        "version": 1, "servers": {SERVER: {"interface": "awg0", "tool": "/usr/bin/awg"}},
    }).encode())
    assert policy == POLICY
    for interface, tool in (
        ("../wg0", "/usr/bin/awg"),
        ("wg0", "/bin/sh"),
        ("wg0;id", "/usr/bin/awg"),
    ):
        with pytest.raises(AgentError):
            load_policy(json.dumps({
                "version": 1, "servers": {SERVER: {"interface": interface, "tool": tool}},
            }).encode())
    with pytest.raises(AgentError, match="Unsigned command"):
        apply_removal(None, POLICY, "/tmp/test.db", execute=True)


def test_execute_and_idempotent_recheck(signer, tmp_path):
    job = verify_job(signed(signer), pubkey(signer), now=NOW)
    runner = FakeRunner({PEER})
    state = tmp_path / "state.db"
    first = apply_removal(job, POLICY, state, execute=True, runner=runner, now=NOW)
    assert first["status"] == "removed_from_live_interface"
    assert PEER not in runner.peers
    assert len([x for x in runner.calls if x[1] == "set"]) == 1
    second = apply_removal(job, POLICY, state, execute=True, runner=runner, now=NOW)
    assert second["status"] in ("already_absent_from_live_interface", "already_applied_locally")
    assert len([x for x in runner.calls if x[1] == "set"]) == 1
    # Another service could restore a peer from a persistent config. Replay must re-check!
    runner.peers.add(PEER)
    third = apply_removal(job, POLICY, state, execute=True, runner=runner, now=NOW)
    assert third["status"] == "removed_from_live_interface"
    assert len([x for x in runner.calls if x[1] == "set"]) == 2


def test_reject_untrusted_server_and_stale_revision(signer, tmp_path):
    job = verify_job(signed(signer), pubkey(signer), now=NOW)
    state = tmp_path / "state.db"
    with pytest.raises(AgentError, match="not authorized"):
        apply_removal(job, {}, state, execute=True, now=NOW, runner=FakeRunner())
    apply_removal(job, POLICY, state, execute=True, now=NOW, runner=FakeRunner())
    old = verify_job(signed(signer, revision=1), pubkey(signer), now=NOW)
    with pytest.raises(AgentError, match="Stale"):
        apply_removal(old, POLICY, state, execute=True, now=NOW, runner=FakeRunner())
    conflicting = verify_job(signed(signer, public_key=base64.b64encode(b"\x33" * 32).decode()), pubkey(signer), now=NOW)
    with pytest.raises(AgentError, match="Conflicting"):
        apply_removal(conflicting, POLICY, state, execute=True, now=NOW, runner=FakeRunner())


def test_failed_operation_does_not_mark_applied(signer, tmp_path):
    job = verify_job(signed(signer), pubkey(signer), now=NOW)
    state = tmp_path / "state.db"
    with pytest.raises(AgentError, match="operation failed"):
        apply_removal(job, POLICY, state, execute=True, now=NOW, runner=FakeRunner({PEER}, fail=True))
    with sqlite3.connect(state) as connection:
        count = connection.execute("SELECT COUNT(*) FROM applied_removals").fetchone()[0]
        assert count == 0
    with pytest.raises(AgentError, match="still present"):
        apply_removal(job, POLICY, state, execute=True, now=NOW, runner=FakeRunner({PEER}, persist=True))
    with sqlite3.connect(state) as connection:
        count = connection.execute("SELECT COUNT(*) FROM applied_removals").fetchone()[0]
        assert count == 0


def test_reject_expired_at_execution(signer, tmp_path):
    job = verify_job(signed(signer), pubkey(signer), now=NOW)
    with pytest.raises(AgentError, match="expired"):
        apply_removal(job, POLICY, tmp_path / "state.db", execute=True, now=NOW + 101, runner=FakeRunner())
