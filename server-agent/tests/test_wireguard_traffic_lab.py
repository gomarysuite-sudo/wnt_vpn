"""Opt-in real kernel traffic lab. No existing host network or remote endpoints."""
import base64
import hashlib
import json
import os
import select
import subprocess
import sys
import time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wnt_agent.core import AgentError, LocalInterface, apply_removal, canonical, verify_job
from wnt_agent.lab_provision import apply_add, observe_add

IP = "/usr/sbin/ip"
WG = "/usr/bin/wg"
PING = "/usr/bin/ping"
NSENTER = "/usr/bin/nsenter"
UNSHARE = "/usr/bin/unshare"
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"}


def run(*args, prefix=(), data=None, expect=0):
    result = subprocess.run(
        [*prefix, *args], input=data, capture_output=True, text=True,
        timeout=15, check=False, env=ENV)
    expected = expect if isinstance(expect, tuple) else (expect,)
    if result.returncode not in expected:
        pytest.fail("Isolated traffic lab command failed: " + args[0] + " " + args[1])
    return result.stdout.strip()


def require_empty_namespace():
    if os.geteuid() != 0:
        pytest.fail("Traffic lab requires root in a disposable namespace")
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        pytest.fail("Refusing PID 1 network namespace")
    links = json.loads(run(IP, "-j", "link", "show"))
    if len(links) != 1 or links[0]["ifname"] != "lo":
        pytest.fail("Refusing nonempty network namespace")
    if run(IP, "route", "show", "default") or run(IP, "-6", "route", "show", "default"):
        pytest.fail("Refusing namespace with a default route")


@pytest.mark.skipif(os.environ.get("WNT_TRAFFIC_LAB") != "1",
                    reason="requires explicitly isolated WireGuard traffic lab")
def test_real_wireguard_traffic_then_signed_removal(tmp_path):
    require_empty_namespace()
    os.chmod(tmp_path, 0o700)
    # A child process pins a second anonymous network namespace; closing
    # stdin and terminating it releases the namespace. No named netns mounts.
    child = subprocess.Popen(
        [UNSHARE, "--net", "--", sys.executable, "-c",
         "import sys; print('ready', flush=True); sys.stdin.buffer.read()"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=ENV)
    try:
        readable, _, _ = select.select([child.stdout], [], [], 5)
        if not readable or child.stdout.readline() != b"ready\n":
            pytest.fail("Cannot start isolated peer namespace")
        if (os.stat(f"/proc/{child.pid}/ns/net").st_ino
                == os.stat("/proc/self/ns/net").st_ino):
            pytest.fail("Peer namespace not isolated")
        peer = (NSENTER, "-t", str(child.pid), "-n", "--")
        links = json.loads(run(IP, "-j", "link", "show", prefix=peer))
        if len(links) != 1 or links[0]["ifname"] != "lo":
            pytest.fail("Peer namespace not empty")

        run(IP, "link", "set", "lo", "up")
        run(IP, "link", "set", "lo", "up", prefix=peer)
        run(IP, "link", "add", "labunder0", "type", "veth", "peer", "name", "labunder1")
        run(IP, "link", "set", "labunder1", "netns", str(child.pid))
        run(IP, "addr", "add", "192.0.2.1/30", "dev", "labunder0")
        run(IP, "addr", "add", "192.0.2.2/30", "dev", "labunder1", prefix=peer)
        run(IP, "link", "set", "labunder0", "up")
        run(IP, "link", "set", "labunder1", "up", prefix=peer)

        private_a, private_b = run(WG, "genkey"), run(WG, "genkey")
        public_a = run(WG, "pubkey", data=private_a + "\n")
        public_b = run(WG, "pubkey", data=private_b + "\n")
        run(IP, "link", "add", "labwg0", "type", "wireguard")
        run(IP, "link", "add", "labwg1", "type", "wireguard", prefix=peer)

        run(WG, "setconf", "labwg0", "/dev/stdin", data=(
            "[Interface]\nPrivateKey = " + private_a + "\nListenPort = 51820\n"))
        run(WG, "setconf", "labwg1", "/dev/stdin", prefix=peer, data=(
            "[Interface]\nPrivateKey = " + private_b + "\nListenPort = 51821\n"
            "[Peer]\nPublicKey = " + public_a +
            "\nAllowedIPs = 198.51.100.1/32\nEndpoint = 192.0.2.1:51820\n"))
        run(IP, "addr", "add", "198.51.100.1/30", "dev", "labwg0")
        run(IP, "addr", "add", "198.51.100.2/30", "dev", "labwg1", prefix=peer)
        run(IP, "link", "set", "labwg0", "up")
        run(IP, "link", "set", "labwg1", "up", prefix=peer)

        server = str(uuid4())
        intent = str(uuid4())
        signer = Ed25519PrivateKey.generate()
        now = int(time.time())
        signing_public = signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        ledger = tmp_path / "traffic-state.sqlite"

        def sign(payload):
            return json.dumps({"payload": payload, "signature": base64.b64encode(
                signer.sign(canonical(payload))).decode("ascii")}).encode()

        addition = sign({"version": 1, "intent_id": intent, "server_id": server,
                         "revision": 1, "action": "add", "public_key": public_b,
                         "allowed_ip": "198.51.100.2/32", "expires_at": now + 120})
        node_signer = Ed25519PrivateKey.generate()
        assert not run(WG, "show", "labwg0", "peers")
        with pytest.raises(AgentError, match="Expected peer not observed"):
            observe_add(addition, signing_public, server, ledger, node_signer)
        assert apply_add(addition, signing_public, server, ledger) == "validated_only"
        assert not run(WG, "show", "labwg0", "peers")
        assert apply_add(addition, signing_public, server, ledger, execute=True) == "lab_peer_observed_only"
        with pytest.raises(AgentError):
            apply_add(addition, signing_public, server, ledger, execute=True)

        with pytest.raises(AgentError, match="Separate laboratory node"):
            observe_add(addition, signing_public, server, ledger, signer)
        signed_observation = json.loads(observe_add(
            addition, signing_public, server, ledger, node_signer))
        observed = signed_observation["payload"]
        node_signer.public_key().verify(base64.b64decode(signed_observation["signature"]),
                                        canonical(observed))
        assert observed["server_public_key"] == public_a
        assert observed["public_key"] == public_b
        assert observed["job_sha256"] == hashlib.sha256(addition).hexdigest()
        assert observed["status"] == "lab_peer_observed_only"
        assert observed["intent_id"] == intent

        # Real bidirectional ICMP. The client initiates the handshake because
        # the added server peer has no preconfigured endpoint.
        run(PING, "-n", "-c", "3", "-W", "3", "198.51.100.1", prefix=peer)
        run(PING, "-n", "-c", "3", "-W", "3", "198.51.100.2")
        for iface, prefix in (("labwg0", ()), ("labwg1", peer)):
            handshake = run(WG, "show", iface, "latest-handshakes", prefix=prefix).split()
            transfer = run(WG, "show", iface, "transfer", prefix=prefix).split()
            assert len(handshake) == 2 and int(handshake[1]) > 0
            assert len(transfer) == 3 and int(transfer[1]) > 0 and int(transfer[2]) > 0

        removal = sign({"version": 1, "intent_id": intent, "server_id": server,
                        "revision": 2, "action": "remove", "public_key": public_b,
                        "expires_at": now + 120})
        job = verify_job(removal, signing_public)
        result = apply_removal(job, {server: LocalInterface("labwg0", WG)},
                               ledger, execute=True)
        assert result["status"] == "removed_from_live_interface"
        assert not run(WG, "show", "labwg0", "peers")
        with pytest.raises(AgentError, match="existing removal state"):
            apply_add(addition, signing_public, server, ledger, execute=True)
        assert not run(WG, "show", "labwg0", "peers")

        with pytest.raises(AgentError, match="existing removal state"):
            observe_add(addition, signing_public, server, ledger, node_signer)

        # The underlying link remains healthy; tunnel traffic fails in both
        # directions after revocation. No fallback route to the test peer.
        run(PING, "-n", "-c", "1", "-W", "2", "192.0.2.2")
        run(PING, "-n", "-c", "1", "-W", "2", "192.0.2.1", prefix=peer)
        assert "dev labwg0" in run(IP, "route", "get", "198.51.100.2")
        assert "dev labwg1" in run(IP, "route", "get", "198.51.100.1", prefix=peer)
        run(PING, "-n", "-c", "1", "-W", "2", "198.51.100.2", expect=(1, 2))
        run(PING, "-n", "-c", "1", "-W", "2", "198.51.100.1", prefix=peer, expect=(1, 2))
    finally:
        # Outer namespace is released by unshare when the test exits.
        if child.stdin:
            child.stdin.close()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
        if child.stdout:
            child.stdout.close()
