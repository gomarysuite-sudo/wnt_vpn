"""Local-removal reconciliation and state-file permission regression tests."""
import base64
import json
import os
import sqlite3
import subprocess
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import (
    AgentError, LocalInterface, apply_removal, canonical, verify_job,
)
from wnt_agent.reconcile import reconcile_local_removals


NOW = 2_000_000_000
SERVER = str(uuid4())
INTENT = str(uuid4())
KEY = base64.b64encode(b"\x22" * 32).decode()
POLICY = {SERVER: LocalInterface("awg0", "/usr/bin/awg")}


@pytest.fixture
def signed_job():
    controller = Ed25519PrivateKey.generate()
    payload = {
        "version": 1, "intent_id": INTENT, "server_id": SERVER,
        "revision": 2, "action": "remove", "public_key": KEY,
        "expires_at": NOW + 100,
    }
    envelope = {
        "payload": payload,
        "signature": base64.b64encode(controller.sign(canonical(payload))).decode(),
    }
    public = controller.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return verify_job(json.dumps(envelope).encode(), public, now=NOW)


class FakeWG:
    def __init__(self, peers=None, *, sticky=False):
        self.peers = set(peers or [])
        self.calls = []
        self.sticky = sticky

    def __call__(self, args, **kw):
        assert kw["shell"] is False
        self.calls.append(args)
        if args[1] == "show":
            return subprocess.CompletedProcess(args, 0, stdout="\n".join(sorted(self.peers)))
        assert args == ["/usr/bin/awg", "set", "awg0", "peer", KEY, "remove"]
        if not self.sticky:
            self.peers.remove(KEY)
        return subprocess.CompletedProcess(args, 0, stdout="")


def test_restored_peer_is_detected_and_removed(signed_job, tmp_path):
    runner = FakeWG({KEY})
    state = tmp_path / "removals.sqlite"
    result = apply_removal(signed_job, POLICY, state, execute=True, runner=runner, now=NOW)
    assert result["status"] == "removed_from_live_interface"
    assert state.stat().st_mode & 0o777 == 0o600
    runner.peers.add(KEY)
    dry = reconcile_local_removals(state, POLICY, runner=runner, execute=False)
    assert dry == {"checked": 1, "already_absent": 0, "would_remove": 1, "removed": 0}
    assert KEY in runner.peers
    applied = reconcile_local_removals(state, POLICY, runner=runner, execute=True)
    assert applied["removed"] == 1
    assert KEY not in runner.peers
    after = reconcile_local_removals(state, POLICY, runner=runner, execute=True)
    assert after["already_absent"] == 1 and after["removed"] == 0


def test_reconcile_requires_existing_protected_state(signed_job, tmp_path):
    state = tmp_path / "not-present.sqlite"
    with pytest.raises(AgentError, match="state"):
        reconcile_local_removals(state, POLICY)
    assert not state.exists()
    with pytest.raises(AgentError, match="state"):
        apply_removal(signed_job, POLICY, "relative-state.sqlite", execute=True,
                      runner=FakeWG({KEY}), now=NOW)


def test_reject_insecure_directory_and_symlink(signed_job, tmp_path):
    runner = FakeWG({KEY})
    state = tmp_path / "state.db"
    os.chmod(tmp_path, 0o755)
    try:
        with pytest.raises(AgentError, match="Insecure"):
            apply_removal(signed_job, POLICY, state, execute=True, runner=runner, now=NOW)
        assert not runner.calls
    finally:
        os.chmod(tmp_path, 0o700)

    real = tmp_path / "real.db"
    real.write_bytes(b"not-a-database")
    os.chmod(real, 0o600)
    symlink = tmp_path / "fake.db"
    symlink.symlink_to(real)
    with pytest.raises(AgentError, match="Insecure"):
        apply_removal(signed_job, POLICY, symlink, execute=True, runner=runner, now=NOW)
    assert not runner.calls


def test_tampered_ledger_fails_before_network_change(signed_job, tmp_path):
    state = tmp_path / "state.db"
    apply_removal(signed_job, POLICY, state, execute=True,
                  runner=FakeWG({KEY}), now=NOW)
    with sqlite3.connect(state) as connection:
        connection.execute("UPDATE applied_removals SET public_key='nonsense'")
        connection.commit()
    fake = FakeWG({KEY})
    with pytest.raises(AgentError, match="Corrupt"):
        reconcile_local_removals(state, POLICY, execute=True, runner=fake)
    assert fake.calls == []


def test_unallowlisted_server_fails_before_change(signed_job, tmp_path):
    state = tmp_path / "state.db"
    apply_removal(signed_job, POLICY, state, execute=True,
                  runner=FakeWG({KEY}), now=NOW)
    fake = FakeWG({KEY})
    with pytest.raises(AgentError, match="allowlist"):
        reconcile_local_removals(state, {}, execute=True, runner=fake)
    assert fake.calls == []


def test_failure_never_claims_removed(signed_job, tmp_path):
    state = tmp_path / "state.db"
    apply_removal(signed_job, POLICY, state, execute=True,
                  runner=FakeWG({KEY}), now=NOW)
    fake = FakeWG({KEY}, sticky=True)
    with pytest.raises(AgentError, match="still present"):
        reconcile_local_removals(state, POLICY, execute=True, runner=fake)
    assert KEY in fake.peers


def test_reconcile_is_bounded(signed_job, tmp_path):
    state = tmp_path / "state.db"
    apply_removal(signed_job, POLICY, state, execute=True,
                  runner=FakeWG({KEY}), now=NOW)
    fake = FakeWG()
    with pytest.raises(AgentError, match="bound"):
        reconcile_local_removals(state, POLICY, execute=True, max_rows=0, runner=fake)
    assert fake.calls == []
