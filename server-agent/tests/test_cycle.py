"""Independent test-only unit checks for the one-shot security boundary."""
import base64
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import wnt_agent.cycle as workflow
from wnt_agent.core import LocalInterface, VerifiedRemoval
from wnt_agent.upload import UploadError, read_signed_receipt
from wnt_agent.cycle_cli import read_local_policy


NOW = 2_000_000_000
SERVER = str(uuid4())
INTENT = str(uuid4())
PEER = base64.b64encode(b"\x33" * 32).decode()
POLICY = {SERVER: LocalInterface("awg0", "/usr/bin/awg")}


@pytest.fixture
def job():
    return VerifiedRemoval(INTENT, SERVER, 2, PEER, NOW + 100)


def key_bytes():
    signer = Ed25519PrivateKey.generate()
    return signer.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def run(tmp_path, *, execute=False, acknowledge=False, private=None, output=None):
    return workflow.run_once(
        "https://localhost:8443", SERVER, "ca", "cert", "client-key",
        b"controller-public-key", POLICY, tmp_path / "removals.db",
        execute=execute, acknowledge_test_only=acknowledge,
        node_private_pem=private, receipt_output=output, now=NOW)


@pytest.mark.parametrize("origin", [
    "https://example.com", "http://localhost:8443",
    "https://127.0.0.1:8443", "https://user:pass@localhost:8443",
    "https://localhost:8443/other", "https://localhost:8443/?debug=1",
])
def test_one_shot_cannot_run_against_remote_or_untrusted_origin(origin):
    with pytest.raises(workflow.CycleError):
        workflow._loopback_test_origin(origin)


def test_no_job_has_no_side_effects(monkeypatch, tmp_path):
    monkeypatch.setattr(workflow, "fetch_verified_job", lambda *a, **k: None)
    assert run(tmp_path) == {"status": "no_signed_removal", "executed": False}
    assert not (tmp_path / "removals.db").exists()


def test_dry_run_calls_only_nonexecuting_path(monkeypatch, tmp_path, job):
    calls = []
    monkeypatch.setattr(workflow, "fetch_verified_job", lambda *a, **k: (b"signed", job))

    def apply(*args, **kwargs):
        calls.append(kwargs["execute"])
        return {"intent_id": INTENT, "revision": 2, "status": "validated_only"}

    monkeypatch.setattr(workflow, "apply_removal", apply)
    assert run(tmp_path)["status"] == "validated_only"
    assert calls == [False]
    assert not (tmp_path / "removals.db").exists()


def test_explicit_approval_is_required_before_fetch(monkeypatch, tmp_path):
    monkeypatch.setattr(workflow, "fetch_verified_job",
                        lambda *a, **k: pytest.fail("Unsafe network fetch"))
    with pytest.raises(workflow.CycleError, match="approval"):
        run(tmp_path, execute=True, private=key_bytes(),
            output=tmp_path / "not-created.json")
    assert not (tmp_path / "not-created.json").exists()


def test_existing_receipt_prevents_privileged_action(monkeypatch, tmp_path):
    os.chmod(tmp_path, 0o700)
    receipt = tmp_path / "existing.json"
    receipt.write_text("KEEP")
    os.chmod(receipt, 0o600)
    monkeypatch.setattr(workflow, "fetch_verified_job",
                        lambda *a, **k: pytest.fail("Fetched after failed preflight"))
    with pytest.raises(workflow.CycleError, match="overwrite"):
        run(tmp_path, execute=True, acknowledge=True,
            private=key_bytes(), output=receipt)
    assert receipt.read_text() == "KEEP"


def test_failed_ack_preserves_protected_signed_receipt(monkeypatch, tmp_path, job):
    os.chmod(tmp_path, 0o700)
    receipt = tmp_path / "unsent.json"
    monkeypatch.setattr(workflow, "fetch_verified_job", lambda *a, **k: (b"signed", job))
    monkeypatch.setattr(workflow, "apply_removal",
                        lambda *a, **k: {
                            "intent_id": INTENT, "revision": 2,
                            "status": "already_absent_from_live_interface",
                        })

    def failed_upload(*a, **k):
        raise UploadError("Simulated network failure")

    monkeypatch.setattr(workflow, "upload_signed_receipt", failed_upload)
    with pytest.raises(workflow.CycleError, match="saved but not acknowledged"):
        run(tmp_path, execute=True, acknowledge=True,
            private=key_bytes(), output=receipt)
    assert receipt.exists()
    assert receipt.stat().st_mode & 0o777 == 0o600
    raw, payload = read_signed_receipt(receipt, SERVER, now=NOW)
    assert raw and payload["intent_id"] == INTENT
    assert payload["status"] == "already_absent_from_live_interface"


def test_invalid_node_signing_key_blocks_operation(monkeypatch, tmp_path):
    monkeypatch.setattr(workflow, "fetch_verified_job",
                        lambda *a, **k: pytest.fail("Fetched with bad signing key"))
    with pytest.raises(workflow.CycleError, match="signing key"):
        run(tmp_path, execute=True, acknowledge=True, private=b"invalid",
            output=tmp_path / "bad.json")


def test_policy_is_owner_only_and_cannot_be_swapped_for_symlink(tmp_path):
    import json
    os.chmod(tmp_path, 0o700)
    original = tmp_path / "policy.json"
    original.write_text(json.dumps({
        "version": 1,
        "servers": {SERVER: {"interface": "awg0", "tool": "/usr/bin/awg"}},
    }))
    os.chmod(original, 0o600)
    assert read_local_policy(original) == POLICY
    os.chmod(original, 0o666)
    with pytest.raises((workflow.CycleError, workflow.PullError)):
        read_local_policy(original)
    os.chmod(original, 0o600)
    link = tmp_path / "policy-link.json"
    link.symlink_to(original)
    with pytest.raises((workflow.CycleError, workflow.PullError)):
        read_local_policy(link)
