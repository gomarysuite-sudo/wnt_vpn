"""Persistent peer config candidate tests; no real interface/config is modified."""
import base64
import json
import os
import sqlite3
import subprocess
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import LocalInterface, apply_removal, canonical, verify_job
from wnt_agent.persistent_plan import (
    PlanError, confirmed_removals, render_removed_peers, stage_persistent_candidate,
)


SERVER = str(uuid4())
INTENT = str(uuid4())
PEER = base64.b64encode(b"\x17" * 32).decode()
OTHER = base64.b64encode(b"\x29" * 32).decode()
POLICY = {SERVER: LocalInterface("awg0", "/usr/bin/awg")}
NOW = 2_000_000_000


class FakeWG:
    def __init__(self):
        self.peers = {PEER}
        self.calls = []

    def __call__(self, argv, **kwargs):
        assert kwargs["shell"] is False
        self.calls.append(argv)
        if argv[1] == "show":
            return subprocess.CompletedProcess(
                argv, 0, stdout="\n".join(sorted(self.peers)))
        assert argv == ["/usr/bin/awg", "set", "awg0", "peer", PEER, "remove"]
        self.peers.remove(PEER)
        return subprocess.CompletedProcess(argv, 0, stdout="")


def config(*, save="false", key=PEER):
    return (
        "# WNT test-only header\n"
        "[Interface]\n"
        "PrivateKey = THIS_IS_NOT_A_REAL_PRIVATE_KEY\n"
        "Address = 10.77.0.1/24\n"
        "Jc = 4\n"
        "SaveConfig = " + save + "\n"
        "\n"
        "[Peer]\n"
        "PublicKey = " + key + "\n"
        "AllowedIPs = 10.77.0.2/32\n"
        "PresharedKey = TEST_PRIVATE_PRESHARED_VALUE\n"
        "\n"
        "[Peer]\n"
        "PublicKey = " + OTHER + "\n"
        "AllowedIPs = 10.77.0.3/32\n"
        "# Keep this peer and comment intact\n"
    ).encode()


@pytest.fixture
def env(tmp_path):
    signer = Ed25519PrivateKey.generate()
    payload = {
        "version": 1, "intent_id": INTENT, "server_id": SERVER,
        "revision": 2, "action": "remove", "public_key": PEER,
        "expires_at": NOW + 100,
    }
    envelope = {
        "payload": payload,
        "signature": base64.b64encode(signer.sign(canonical(payload))).decode(),
    }
    public = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    job = verify_job(json.dumps(envelope).encode(), public, now=NOW)
    runner = FakeWG()
    ledger = tmp_path / "signed-removals.sqlite"
    result = apply_removal(job, POLICY, ledger, execute=True, runner=runner, now=NOW)
    assert result["status"] == "removed_from_live_interface"
    assert PEER not in runner.peers

    original_dir = tmp_path / "config"
    candidate_dir = tmp_path / "candidates"
    original_dir.mkdir(mode=0o700)
    candidate_dir.mkdir(mode=0o700)
    active = original_dir / "awg0.conf"
    active.write_bytes(config())
    os.chmod(active, 0o600)
    yield ledger, active, candidate_dir / "candidate.conf", runner


def test_candidate_only_removed_signed_key_and_preserves_every_other_byte(env):
    ledger, active, output, runner = env
    before = active.read_bytes()
    expected = before[:before.index(b"[Peer]\n")] + (
        "[Peer]\nPublicKey = " + OTHER +
        "\nAllowedIPs = 10.77.0.3/32\n"
        "# Keep this peer and comment intact\n"
    ).encode()
    report = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    assert report["status"] == "candidate_only_not_installed"
    assert report["removed_peer_sections"] == 1
    assert report["active_config_unchanged"] is True
    assert active.read_bytes() == before
    assert output.read_bytes() == expected
    assert output.stat().st_mode & 0o777 == 0o600
    assert b"THIS_IS_NOT_A_REAL_PRIVATE_KEY" in output.read_bytes()
    assert b"TEST_PRIVATE_PRESHARED_VALUE" not in output.read_bytes()
    assert report["original_sha256"] != report["candidate_sha256"]
    assert confirmed_removals(ledger, POLICY, SERVER) == frozenset({PEER})
    # This operation must never invoke WireGuard tools.
    assert len(runner.calls) == 3


def test_absent_signed_key_produces_no_candidate(env):
    ledger, active, output, _ = env
    active.write_bytes(config(key=base64.b64encode(b"\x31" * 32).decode()))
    with pytest.raises(PlanError, match="No previously removed peer"):
        stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    assert not output.exists()


@pytest.mark.parametrize("bad", [
    b"[Interface]\nSaveConfig = true\n",
    b"[Interface]\nSaveConfig = TRUE # dangerous\n",
    b"[Interface]\nSaveConfig = 1\n",
    b"[Interface]\nSaveConfig = unexpected\n",
    b"[Interface]\nPrivateKey = some\n[Unknown]\nStuff=1\n",
    b"[Peer]\nPublicKey = something\n",
    b"[Interface]\nPrivateKey = foo\n[Peer]\nAllowedIPs=10.0.0.2\n",
    b"[Interface]\nPrivateKey = foo\n[Interface]\nPrivateKey = another\n",
    b"[Interface]\nInclude = /tmp/other.conf\n",
    b"[Interface]\nPrivateKey = foo\r\n",
    b"\x00[Interface]\n",
    b"[Interface]\nPrivateKey = foo\n[Peer]\nPublicKey = bad\n",
])
def test_config_with_unsafe_semantics_is_rejected(bad):
    with pytest.raises(PlanError):
        render_removed_peers(bad, {PEER})


def test_duplicate_peer_sections_fail_closed():
    original = (
        "[Interface]\nPrivateKey = placeholder\n"
        "[Peer]\nPublicKey = " + PEER + "\n"
        "[Peer]\nPublicKey = " + PEER + "\n"
    ).encode()
    with pytest.raises(PlanError, match="duplicate peer"):
        render_removed_peers(original, {PEER})


def test_duplicate_public_key_within_one_peer_rejected():
    original = (
        "[Interface]\nPrivateKey = placeholder\n"
        "[Peer]\nPublicKey = " + PEER + "\n"
        "PublicKey = " + OTHER + "\n"
    ).encode()
    with pytest.raises(PlanError, match="Duplicate PublicKey"):
        render_removed_peers(original, {PEER})


def test_unsupported_requested_peer_key_rejected():
    with pytest.raises(PlanError, match="canonical peer key"):
        render_removed_peers(config(), {"not-base64"})
    with pytest.raises(PlanError, match="canonical peer key"):
        render_removed_peers(config(), {base64.b64encode(b"\x00" * 32).decode()})


def test_large_config_rejected_without_exposing_private_contents():
    with pytest.raises(PlanError, match="oversized"):
        render_removed_peers(b"x" * 524289, {PEER})


def test_prevent_overwriting_live_source_or_existing_candidate(env):
    ledger, active, output, _ = env
    original = active.read_bytes()
    with pytest.raises(PlanError, match="Cannot overwrite"):
        stage_persistent_candidate(ledger, POLICY, SERVER, active, active)
    assert active.read_bytes() == original
    output.write_bytes(b"DO_NOT_OVERWRITE")
    os.chmod(output, 0o600)
    with pytest.raises(PlanError):
        stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    assert output.read_bytes() == b"DO_NOT_OVERWRITE"


def test_reject_insecure_and_symlinked_config_source(env):
    ledger, active, output, _ = env
    os.chmod(active, 0o644)
    with pytest.raises(PlanError, match="owner-private"):
        stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    os.chmod(active, 0o600)
    link = active.parent / "awg0-link.conf"
    link.symlink_to(active)
    with pytest.raises(PlanError):
        stage_persistent_candidate(ledger, POLICY, SERVER, link, output)
    assert not output.exists()


def test_refuse_wrong_server_and_unallowlisted_interface(env):
    ledger, active, output, _ = env
    with pytest.raises(PlanError, match="not mapped"):
        stage_persistent_candidate(ledger, {}, SERVER, active, output)
    with pytest.raises(PlanError, match="not mapped"):
        stage_persistent_candidate(ledger, POLICY, str(uuid4()), active, output)
    assert not output.exists()


def test_corrupt_signed_removal_ledger_cannot_authorize_config_change(env):
    ledger, active, output, _ = env
    with sqlite3.connect(ledger) as c:
        c.execute("UPDATE applied_removals SET public_key = 'invalid'")
        c.commit()
    with pytest.raises(PlanError, match="Corrupt"):
        stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    assert not output.exists()


def test_saveconfig_false_is_allowed_but_true_is_not():
    candidate, removed = render_removed_peers(config(save="false"), {PEER})
    assert removed == 1 and PEER.encode() not in candidate
    with pytest.raises(PlanError, match="SaveConfig"):
        render_removed_peers(config(save="true"), {PEER})


def test_do_not_rewrite_unrelated_peer_or_interface():
    contents = config()
    candidate, count = render_removed_peers(contents, {PEER})
    assert count == 1
    assert (b"[Interface]\nPrivateKey = THIS_IS_NOT_A_REAL_PRIVATE_KEY"
            in candidate)
    assert OTHER.encode() in candidate
    assert b"AllowedIPs = 10.77.0.3/32" in candidate
