"""Opt-in real Linux WG/AWG tests; never run against an existing interface."""
import base64
import json
import os
import subprocess
import time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import LocalInterface, apply_removal, canonical, verify_job
from wnt_agent.persistent_install import guarded_install_candidate
from wnt_agent.persistent_plan import stage_persistent_candidate
from wnt_agent.reconcile import reconcile_local_removals


IP = "/usr/sbin/ip"
IFACE = "wntlab0"


def command(*args, input_text=None):
    result = subprocess.run(
        args, input=input_text, capture_output=True, text=True, timeout=15,
        check=False, env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"},
    )
    # Do not include generated configuration or keys in failure messages.
    if result.returncode:
        pytest.fail("Isolated lab command failed: " + args[0] + " " + args[1])
    return result.stdout.strip()


def require_isolated_namespace():
    if os.geteuid() != 0:
        pytest.fail("Kernel lab requires root in a disposable network namespace")
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        pytest.fail("Refusing kernel lab in PID 1 network namespace")
    links = json.loads(command(IP, "-j", "link", "show"))
    if len(links) != 1 or links[0]["ifname"] != "lo":
        pytest.fail("Refusing kernel lab in a nonempty network namespace")


@pytest.mark.parametrize("tool,kind,config_extra", [
    pytest.param(
        "/usr/bin/wg", "wireguard", "",
        marks=pytest.mark.skipif(os.environ.get("WNT_KERNEL_LAB") != "1",
                                 reason="requires explicitly isolated WG kernel lab"),
        id="wireguard",
    ),
    pytest.param(
        "/usr/bin/awg", "amneziawg", "\nJc = 4\nJmin = 40\nJmax = 70",
        marks=pytest.mark.skipif(os.environ.get("WNT_AWG_KERNEL_LAB") != "1",
                                 reason="requires explicitly isolated AWG kernel lab"),
        id="amneziawg",
    ),
])
def test_revoked_peer_stays_absent_after_interface_recreation(tmp_path, tool, kind, config_extra):
    require_isolated_namespace()
    os.chmod(tmp_path, 0o700)
    private = command(tool, "genkey")
    revoked = command(tool, "pubkey", input_text=command(tool, "genkey") + "\n")
    retained = command(tool, "pubkey", input_text=command(tool, "genkey") + "\n")
    active = tmp_path / (IFACE + ".conf")
    active.write_text(
        "[Interface]\nPrivateKey = " + private + config_extra +
        "\n[Peer]\nPublicKey = " + revoked + "\nAllowedIPs = 10.77.0.2/32" +
        "\n[Peer]\nPublicKey = " + retained + "\nAllowedIPs = 10.77.0.3/32\n",
        encoding="ascii",
    )
    os.chmod(active, 0o600)
    candidate = tmp_path / "candidate.conf"
    backup = tmp_path / "original.conf"
    ledger = tmp_path / "removals.sqlite"
    server = str(uuid4())
    policy = {server: LocalInterface(IFACE, tool)}
    signer = Ed25519PrivateKey.generate()
    now = int(time.time())
    payload = {
        "version": 1, "intent_id": str(uuid4()), "server_id": server,
        "revision": 1, "action": "remove", "public_key": revoked,
        "expires_at": now + 120,
    }
    envelope = {
        "payload": payload,
        "signature": base64.b64encode(signer.sign(canonical(payload))).decode(),
    }
    public = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    job = verify_job(json.dumps(envelope).encode(), public, now=now)

    def peers():
        return set(command(tool, "show", IFACE, "peers").split())

    def load_config(path):
        # Feed the exact persisted bytes via standard input. The VPN executable
        # does not need access to the private pytest temporary directory.
        command(tool, "setconf", IFACE, "/dev/stdin",
                input_text=path.read_bytes().decode("ascii"))

    def recreate(path):
        command(IP, "link", "delete", "dev", IFACE)
        command(IP, "link", "add", "dev", IFACE, "type", kind)
        load_config(path)

    command(IP, "link", "add", "dev", IFACE, "type", kind)
    try:
        # Keep interface down: no addressing, routing, endpoints or traffic.
        load_config(active)
        assert peers() == {revoked, retained}
        outcome = apply_removal(job, policy, ledger, execute=True)
        assert outcome["status"] == "removed_from_live_interface"
        assert peers() == {retained}

        # Demonstrate the hazard before updating persistent configuration.
        recreate(active)
        assert peers() == {revoked, retained}
        assert reconcile_local_removals(ledger, policy, execute=False)["would_remove"] == 1
        assert peers() == {revoked, retained}
        assert reconcile_local_removals(ledger, policy, execute=True)["removed"] == 1
        assert peers() == {retained}

        report = stage_persistent_candidate(ledger, policy, server, active, candidate)
        guarded_install_candidate(
            ledger, policy, server, active, candidate, backup,
            report["original_sha256"], report["candidate_sha256"], execute=True)
        if config_extra:
            assert config_extra.encode("ascii") in active.read_bytes()
        # Recreate twice from the installed disk config, not the live state.
        for _ in range(2):
            recreate(active)
            assert peers() == {retained}
            result = reconcile_local_removals(ledger, policy, execute=False)
            assert result["already_absent"] == 1
            assert result["would_remove"] == 0
    finally:
        # Entire namespace is disposable even if cleanup itself fails.
        command(IP, "link", "delete", "dev", IFACE)
