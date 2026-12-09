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


# No-start gate integration: the protected on-disk config can be reviewed
# after the lab-only installer, and any restored revoked peer must fail before
# a future external service manager could load the file.
from wnt_agent.startup_gate import StartupGateError, check_prestart_snapshot
from wnt_agent.startup_gate_cli import main as startup_gate_main


def _install_clean_lab_config(env):
    ledger, active, candidate, runner = env
    staged = stage_persistent_candidate(ledger, POLICY, SERVER, active, candidate)
    backup = candidate.parent / "reviewed-original.conf"
    guarded_install_candidate(
        ledger, POLICY, SERVER, active, candidate, backup,
        staged["original_sha256"], staged["candidate_sha256"], execute=True)
    return ledger, active, staged, runner


def test_prestart_blocks_revoked_key_in_original_persistent_config(env):
    ledger, active, output, runner = env
    digest = hashlib.sha256(active.read_bytes()).hexdigest()
    with pytest.raises(StartupGateError, match="Revoked peer"):
        check_prestart_snapshot(ledger, POLICY, SERVER, active, digest)
    assert not output.exists()
    assert len(runner.calls) == 3


def test_prestart_passes_clean_lab_candidate_without_starting_vpn(env):
    ledger, active, staged, runner = _install_clean_lab_config(env)
    report = check_prestart_snapshot(
        ledger, POLICY, SERVER, active, staged["candidate_sha256"])
    assert report == {
        "status": "local_snapshot_clean_no_start_performed",
        "server_id": SERVER,
        "interface": "awg0",
        "config_sha256": staged["candidate_sha256"],
        "locally_revoked_keys_checked": 1,
        "stale_peer_sections": 0,
        "vpn_started": False,
    }
    # Three calls occurred in the separate signed local removal setup;
    # neither disk installation nor startup audit touches the live interface.
    assert len(runner.calls) == 3


def test_mock_restart_stays_clean_then_restored_source_blocks_next_check(env):
    ledger, active, staged, runner = _install_clean_lab_config(env)
    # This is intentionally a FILE-ONLY restart simulation, not kernel wg.
    def peer_keys_on_mock_start(data):
        return [
            line.split("=", 1)[1].strip()
            for line in data.decode().splitlines()
            if line.lstrip().startswith("PublicKey")
        ]
    assert PEER not in peer_keys_on_mock_start(active.read_bytes())
    assert OTHER in peer_keys_on_mock_start(active.read_bytes())
    assert check_prestart_snapshot(
        ledger, POLICY, SERVER, active, staged["candidate_sha256"]
    )["vpn_started"] is False
    # Another privileged config manager might restore stale config later.
    active.write_bytes(config())
    os.chmod(active, 0o600)
    with pytest.raises(StartupGateError, match="Revoked peer"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active,
            hashlib.sha256(active.read_bytes()).hexdigest())
    assert len(runner.calls) == 3


def test_prestart_refuses_config_hash_drift_even_if_revoked_key_absent(env):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    active.write_bytes(active.read_bytes() + b"# unauthorized external edit\n")
    with pytest.raises(StartupGateError, match="changed"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active, staged["candidate_sha256"])


@pytest.mark.parametrize("line", [
    "PreUp = /usr/bin/awg set awg0 peer BAD remove",
    "PostUp = /usr/bin/awg set awg0 peer BAD add",
    "PreDown = true",
    "PostDown = true",
    "Include = /tmp/external.conf",
    "PostStart = weird",
])
def test_prestart_rejects_executable_hooks_and_unrecognized_directives(env, line):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    contents = active.read_bytes().replace(
        b"[Interface]\n", ("[Interface]\n" + line + "\n").encode())
    active.write_bytes(contents)
    with pytest.raises(PlanError, match="unsupported|forbidden|includes"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active,
            hashlib.sha256(contents).hexdigest())


def test_prestart_rejects_saveconfig_true_in_clean_file(env):
    ledger, active, _, _ = _install_clean_lab_config(env)
    contents = active.read_bytes().replace(b"SaveConfig = false", b"SaveConfig = true")
    active.write_bytes(contents)
    with pytest.raises(PlanError, match="SaveConfig"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active,
            hashlib.sha256(contents).hexdigest())


def test_prestart_refuses_deleted_or_corrupt_applied_removals_ledger(env):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    with sqlite3.connect(ledger) as c:
        c.execute("DELETE FROM applied_removals")
        c.commit()
    with pytest.raises(PlanError, match="No signed"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active, staged["candidate_sha256"])


def test_prestart_refuses_symlinked_or_world_readable_config(env):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    os.chmod(active, 0o644)
    with pytest.raises(PlanError, match="owner-private"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active, staged["candidate_sha256"])
    os.chmod(active, 0o600)
    linked = active.parent / "linked-awg0.conf"
    linked.symlink_to(active)
    with pytest.raises(PlanError):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, linked, staged["candidate_sha256"])


def test_prestart_refuses_wrong_server_id_or_unsupported_policy(env):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    with pytest.raises(PlanError, match="not mapped"):
        check_prestart_snapshot(
            ledger, POLICY, str(uuid4()), active, staged["candidate_sha256"])
    with pytest.raises(PlanError, match="not mapped"):
        check_prestart_snapshot(
            ledger, {}, SERVER, active, staged["candidate_sha256"])


def test_prestart_missing_or_duplicate_interface_privatekey(env):
    ledger, active, staged, _ = _install_clean_lab_config(env)
    contents = active.read_bytes().replace(
        b"PrivateKey = THIS_IS_NOT_A_REAL_PRIVATE_KEY\n", b"")
    active.write_bytes(contents)
    with pytest.raises(StartupGateError, match="private interface key"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active, hashlib.sha256(contents).hexdigest())
    contents = (active.read_bytes().replace(
        b"[Interface]\n", b"[Interface]\nPrivateKey = fake1\nPrivateKey = fake2\n"))
    active.write_bytes(contents)
    with pytest.raises(StartupGateError, match="private interface key"):
        check_prestart_snapshot(
            ledger, POLICY, SERVER, active, hashlib.sha256(contents).hexdigest())


def test_prestart_cli_prints_only_safe_summary_and_never_starts(env, monkeypatch, capsys):
    import sys
    ledger, active, staged, runner = _install_clean_lab_config(env)
    # The helper in persistent_install_cli checks an owner-private /tmp tree.
    labroot = ledger.parent
    policy_path = labroot / "trusted-policy.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "servers": {
            SERVER: {"interface": "awg0", "tool": "/usr/bin/awg"},
        },
    }))
    os.chmod(policy_path, 0o600)
    args = [
        "wnt-startup-gate", "--sandbox-root", str(labroot),
        "--policy", str(policy_path), "--state-db", str(ledger),
        "--server-id", SERVER, "--config", str(active),
        "--expected-sha256", staged["candidate_sha256"],
    ]
    monkeypatch.setattr(sys, "argv", args)
    startup_gate_main()
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "local_snapshot_clean_no_start_performed"
    assert result["vpn_started"] is False
    assert "PrivateKey" not in str(result) and PEER not in str(result)
    assert len(runner.calls) == 3
