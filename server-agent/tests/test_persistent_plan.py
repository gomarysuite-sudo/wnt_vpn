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


# Guarded disk installation has independent SHA256 preconditions, a private
# backup and no running-tunnel changes. All tests mutate disposable copies.
import hashlib

from wnt_agent.persistent_install import guarded_install_candidate
from wnt_agent.persistent_install_cli import _lab_scope


def _stage(env):
    ledger, active, output, runner = env
    report = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    return report, active, output, output.parent / "backup-before-install.conf", runner


def _guarded(env, *, execute=False, backup=None, candidate=None,
             original_hash=None, candidate_hash=None):
    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    return guarded_install_candidate(
        ledger, POLICY, SERVER, active,
        candidate if candidate is not None else output,
        backup if backup is not None else output.parent / "backup.conf",
        original_hash if original_hash is not None else staged["original_sha256"],
        candidate_hash if candidate_hash is not None else staged["candidate_sha256"],
        execute=execute,
    )


def test_reviewed_install_dry_run_never_changes_config_or_creates_backup(env):
    ledger, active, output, runner = env
    original = active.read_bytes()
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    backup = output.parent / "dry-run-backup.conf"
    result = guarded_install_candidate(
        ledger, POLICY, SERVER, active, output, backup,
        staged["original_sha256"], staged["candidate_sha256"])
    assert result["status"] == "validated_only_config_unchanged"
    assert result["backup_created"] is False
    assert active.read_bytes() == original
    assert not backup.exists()
    assert len(runner.calls) == 3


def test_reviewed_install_stages_exclusive_backup_and_swaps_local_copy(env):
    ledger, active, output, runner = env
    original = active.read_bytes()
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    backup = output.parent / "original-private-backup.conf"
    result = guarded_install_candidate(
        ledger, POLICY, SERVER, active, output, backup,
        staged["original_sha256"], staged["candidate_sha256"], execute=True)
    assert result["status"] == "disk_config_updated_service_not_restarted"
    assert result["backup_created"] is True
    assert backup.read_bytes() == original
    assert backup.stat().st_mode & 0o777 == 0o600
    assert active.stat().st_mode & 0o777 == 0o600
    assert active.read_bytes() == output.read_bytes()
    assert PEER.encode() not in active.read_bytes()
    assert OTHER.encode() in active.read_bytes()
    assert hashlib.sha256(active.read_bytes()).hexdigest() == staged["candidate_sha256"]
    assert len(runner.calls) == 3  # Installer never starts/reloads wg/awg.
    lock = active.parent / ".awg0.wnt-install.lock"
    assert lock.exists() and lock.stat().st_mode & 0o777 == 0o600


def test_modified_original_fails_sha256_guard_before_backup(env):
    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    active.write_bytes(active.read_bytes() + b"# external operator edit\n")
    backup = output.parent / "would-not-create.conf"
    with pytest.raises(PlanError, match="checksums"):
        guarded_install_candidate(
            ledger, POLICY, SERVER, active, output, backup,
            staged["original_sha256"], staged["candidate_sha256"], execute=True)
    assert not backup.exists()


def test_modified_candidate_cannot_be_authorized_by_new_hash(env):
    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    original = active.read_bytes()
    output.write_bytes(output.read_bytes() + b"PostUp = arbitrary command\n")
    malicious_hash = hashlib.sha256(output.read_bytes()).hexdigest()
    backup = output.parent / "no-malicious-backup.conf"
    with pytest.raises(PlanError, match="signed-removal-only"):
        guarded_install_candidate(
            ledger, POLICY, SERVER, active, output, backup,
            staged["original_sha256"], malicious_hash, execute=True)
    assert active.read_bytes() == original
    assert not backup.exists()


def test_backup_collision_refused_without_touching_source(env):
    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    before = active.read_bytes()
    backup = output.parent / "protected-existing.conf"
    backup.write_bytes(b"KEEP")
    os.chmod(backup, 0o600)
    with pytest.raises(PlanError, match="Backup already exists"):
        guarded_install_candidate(
            ledger, POLICY, SERVER, active, output, backup,
            staged["original_sha256"], staged["candidate_sha256"], execute=True)
    assert backup.read_bytes() == b"KEEP"
    assert active.read_bytes() == before


def test_replace_failure_preserves_active_file_and_private_backup(monkeypatch, env):
    import wnt_agent.persistent_install as module

    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    original = active.read_bytes()
    backup = output.parent / "recoverable-backup.conf"
    def fail_replace(_src, _dst):
        raise OSError("test injected file system failure")
    monkeypatch.setattr(module.os, "replace", fail_replace)
    with pytest.raises(PlanError, match="installation failed"):
        guarded_install_candidate(
            ledger, POLICY, SERVER, active, output, backup,
            staged["original_sha256"], staged["candidate_sha256"], execute=True)
    assert active.read_bytes() == original
    assert backup.read_bytes() == original
    assert not list(active.parent.glob(".wnt-*.conf.tmp"))


def test_reviewed_checksum_fields_must_be_exact_hex(env):
    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    backup = output.parent / "bad-hash-backup.conf"
    for bad in ("ABC", staged["original_sha256"].upper(), True, None):
        with pytest.raises(PlanError, match="SHA256"):
            guarded_install_candidate(
                ledger, POLICY, SERVER, active, output, backup,
                bad, staged["candidate_sha256"], execute=True)
    assert not backup.exists()


def test_lab_only_cli_scope_rejects_nonlab_path_and_symlink_escape(tmp_path):
    os.chmod(tmp_path, 0o700)
    original = tmp_path / "source.conf"
    original.write_bytes(config())
    os.chmod(original, 0o600)
    _lab_scope(tmp_path, original, tmp_path / "not-yet-created.conf")
    with pytest.raises(PlanError, match="sandbox"):
        _lab_scope("/etc", "/etc/wireguard/wg0.conf")
    outside = tmp_path.parent / "outside.conf"
    with pytest.raises(PlanError, match="lab paths"):
        _lab_scope(tmp_path, outside)
    symlink = tmp_path / "escaped.conf"
    symlink.symlink_to(outside)
    with pytest.raises(PlanError, match="lab paths"):
        _lab_scope(tmp_path, symlink)


def test_permission_failure_closes_temporary_descriptor(monkeypatch, env):
    import wnt_agent.persistent_install as module

    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    original = active.read_bytes()
    backup = output.parent / "permission-failure-backup.conf"
    captured = []
    real_fchmod = module.os.fchmod
    real_mkstemp = module.tempfile.mkstemp

    def track_temp(*args, **kwargs):
        fd, path = real_mkstemp(*args, **kwargs)
        captured.append(fd)
        return fd, path

    def fail_temp_permissions(fd, mode):
        if fd in captured:
            raise OSError("injected temporary permission failure")
        return real_fchmod(fd, mode)

    monkeypatch.setattr(module.tempfile, "mkstemp", track_temp)
    monkeypatch.setattr(module.os, "fchmod", fail_temp_permissions)
    with pytest.raises(PlanError, match="prepare atomic"):
        guarded_install_candidate(
            ledger, POLICY, SERVER, active, output, backup,
            staged["original_sha256"], staged["candidate_sha256"], execute=True)
    assert len(captured) == 1
    with pytest.raises(OSError):
        os.fstat(captured[0])
    assert active.read_bytes() == original
    assert backup.read_bytes() == original
    assert not list(active.parent.glob(".wnt-*.conf.tmp"))


@pytest.mark.parametrize("disk_state, expected", [
    ("original", "original_present_review_required"),
    ("candidate", "candidate_present_durability_unverified"),
    ("unexpected", "unexpected_config_manual_review"),
])
def test_read_only_install_recovery(env, disk_state, expected):
    from wnt_agent.persistent_recovery import assess_install

    ledger, active, output, runner = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    backup = output.parent / "recovery-original.conf"
    guarded_install_candidate(
        ledger, POLICY, SERVER, active, output, backup,
        staged["original_sha256"], staged["candidate_sha256"], execute=True)
    if disk_state == "original":
        active.write_bytes(backup.read_bytes())
    elif disk_state == "unexpected":
        active.write_bytes(output.read_bytes() + b"# unexpected edit\n")
    before = active.read_bytes()
    backup_before = backup.read_bytes()
    outcome = assess_install(
        ledger, POLICY, SERVER, active, backup,
        staged["original_sha256"], staged["candidate_sha256"])
    assert outcome["status"] == expected
    assert outcome["backup_verified"] is True
    assert outcome["configuration_modified"] is False
    assert outcome["live_state_verified"] is False
    assert outcome["durability_verified"] is False
    assert active.read_bytes() == before
    assert backup.read_bytes() == backup_before
    assert len(runner.calls) == 3


def test_recovery_rejects_tampered_backup_and_review_hash(env):
    from wnt_agent.persistent_recovery import assess_install

    ledger, active, output, _ = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, output)
    backup = output.parent / "recovery-original.conf"
    guarded_install_candidate(
        ledger, POLICY, SERVER, active, output, backup,
        staged["original_sha256"], staged["candidate_sha256"], execute=True)
    before = active.read_bytes()
    with pytest.raises(PlanError, match="current removal ledger"):
        assess_install(ledger, POLICY, SERVER, active, backup,
                       staged["original_sha256"], "0" * 64)
    backup.write_bytes(backup.read_bytes() + b"# tampered\n")
    with pytest.raises(PlanError, match="Backup does not match"):
        assess_install(ledger, POLICY, SERVER, active, backup,
                       staged["original_sha256"], staged["candidate_sha256"])
    assert active.read_bytes() == before
