"""Opt-in real kernel traffic lab. No existing host network or remote endpoints."""
import base64
import hashlib
import json
import os
from pathlib import Path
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


@pytest.fixture
def controller_lab(tmp_path, monkeypatch):
    # All controller imports are lab-only; ordinary agent unit tests need
    # neither controller dependencies nor privileges.
    require_empty_namespace()
    from fastapi.testclient import TestClient
    from cryptography.fernet import Fernet
    import pyotp
    from wnt_control.app import create_app
    from wnt_control.db import bootstrap_admin
    from wnt_control.mfa import enroll_admin

    monkeypatch.setenv("WNT_CONTROLLER_PROVISION_LAB", "1")
    app = create_app(f"sqlite:///{tmp_path / 'controller.sqlite'}",
                     rate_limit_key=os.urandom(32), mfa_key=Fernet.generate_key())
    db = app.state.db
    password = "disposable-lab-" + uuid4().hex
    try:
        db.initialize()
        bootstrap_admin(db, "master", password)
        epoch = 2100000000
        app.state.mfa.clock = lambda: epoch
        secret = pyotp.random_base32()
        enroll_admin(db, app.state.mfa, "master", password,
                     pyotp.TOTP(secret).at(epoch), secret=secret)
        epoch += 30
        with TestClient(app) as client:
            def login(username, **extra):
                response = client.post("/v1/auth/login", json={
                    "username": username, "password": password, **extra})
                assert response.status_code == 200
                return {"Authorization": "Bearer " + response.json()["access_token"]}

            admin = login("master", totp_code=pyotp.TOTP(secret).at(epoch))
            response = client.post("/v1/admin/users", headers=admin, json={
                "username": "lab-user", "password": password})
            assert response.status_code == 201
            account = response.json()["id"]
            user = login("lab-user")
            response = client.post("/v1/admin/servers", headers=admin, json={
                "name": "Isolated kernel lab", "region": "LAB",
                "endpoint": "192.0.2.1", "port": 51820, "protocol": "wireguard"})
            assert response.status_code == 201
            server = response.json()["id"]
            grant = f"/v1/admin/users/{account}/servers/{server}"
            assert client.put(grant, headers=admin).status_code == 204
            yield client, db, admin, user, account, server, grant
    finally:
        db.engine.dispose()


@pytest.mark.skipif(os.environ.get("WNT_TRAFFIC_LAB") != "1",
                    reason="requires explicitly isolated WireGuard traffic lab")
def test_real_wireguard_traffic_then_signed_removal(tmp_path, controller_lab):
    from wnt_control.lab_provision import issue_lab_add, lab_client_parameters, LabIssuanceError
    from wnt_control.node_identity import enroll_node_identity
    client, db, admin, user, account, server, grant = controller_lab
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
        run(IP, "addr", "add", "198.51.100.1/30", "dev", "labwg0")
        run(IP, "link", "set", "labwg0", "up")

        device = client.post("/v1/devices", headers=user, json={"platform": "windows"})
        assert device.status_code == 201
        registration = client.post(
            f"/v1/devices/{device.json()['id']}/peers/{server}", headers=user,
            json={"public_key": public_b})
        assert registration.status_code == 202
        intent = registration.json()["id"]
        options = dict(intent_id=intent, expected_server_id=server,
                       expected_account_id=account, confirmed=True)
        signer = Ed25519PrivateKey.generate()
        signing_public = signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        ledger = tmp_path / "traffic-state.sqlite"

        def sign(payload):
            return json.dumps({"payload": payload, "signature": base64.b64encode(
                signer.sign(canonical(payload))).decode("ascii")}).encode()

        addition = issue_lab_add(db, signer, **options)
        node_signer = Ed25519PrivateKey.generate()
        enroll_node_identity(db, server, node_signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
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
        observation_bytes = observe_add(addition, signing_public, server, ledger, node_signer)
        signed_observation = json.loads(observation_bytes)
        observed = signed_observation["payload"]
        node_signer.public_key().verify(base64.b64decode(signed_observation["signature"]),
                                        canonical(observed))
        assert observed["server_public_key"] == public_a
        assert observed["public_key"] == public_b
        assert observed["job_sha256"] == hashlib.sha256(addition).hexdigest()
        assert observed["status"] == "lab_peer_observed_only"
        assert observed["intent_id"] == intent

        params = lab_client_parameters(db, addition, observation_bytes, signing_public, **options)
        assert params == {
            "kind": "wireguard_isolated_lab_v1", "intent_id": intent,
            "server_id": server, "server_public_key": public_a,
            "endpoint": "192.0.2.1", "port": 51820,
            "client_address": "198.51.100.2/32", "allowed_ip": "198.51.100.1/32",
        }
        # The private client key never enters the controller; only verified
        # public parameters are consumed by the actual kernel client.
        run(WG, "setconf", "labwg1", "/dev/stdin", prefix=peer, data=(
            "[Interface]\nPrivateKey = " + private_b + "\nListenPort = 51821\n"
            "[Peer]\nPublicKey = " + params["server_public_key"] +
            "\nAllowedIPs = " + params["allowed_ip"] +
            "\nEndpoint = " + params["endpoint"] + ":" + str(params["port"]) + "\n"))
        run(IP, "addr", "add", params["client_address"], "dev", "labwg1", prefix=peer)
        run(IP, "link", "set", "labwg1", "up", prefix=peer)
        run(IP, "route", "add", params["allowed_ip"], "dev", "labwg1", prefix=peer)

        # Real bidirectional ICMP. The client initiates the handshake because
        # the added server peer has no preconfigured endpoint.
        run(PING, "-n", "-c", "3", "-W", "3", "198.51.100.1", prefix=peer)
        run(PING, "-n", "-c", "3", "-W", "3", "198.51.100.2")
        for iface, prefix in (("labwg0", ()), ("labwg1", peer)):
            handshake = run(WG, "show", iface, "latest-handshakes", prefix=prefix).split()
            transfer = run(WG, "show", iface, "transfer", prefix=prefix).split()
            assert len(handshake) == 2 and int(handshake[1]) > 0
            assert len(transfer) == 3 and int(transfer[1]) > 0 and int(transfer[2]) > 0

        # Run the actual client health adapter inside the peer namespace.
        # Only the public peer key and ephemeral lab IDs cross this boundary.
        # No production profile registry or trusted engine adapter is implied.
        user_source = str(Path(__file__).resolve().parents[2] / "user-client")
        profile_version = str(uuid4())
        generation = uuid4().hex
        health_script = """
import json, sys, time
from wnt_user.protocol_health import ProfileIdentity, review_protocols
from wnt_user.wireguard_health_lab import observe
profile = ProfileIdentity(sys.argv[1], "wireguard", sys.argv[2])
observation, latency = observe(profile, sys.argv[3],
    network_generation=sys.argv[4], confirmed=True)
eligible = [profile] if sys.argv[5] == "granted" else []
review = review_protocols(eligible, [observation], [latency],
    method="authenticated_probe", network_generation=sys.argv[4],
    now_ms=time.monotonic_ns() // 1_000_000)
print(json.dumps({"state": observation.state,
    "samples": latency.measurement.samples_ms,
    "best": review.recommendation.best}))
"""

        def check_client_health(granted):
            return json.loads(run("/usr/bin/env", "WNT_TRAFFIC_LAB=1",
                "PYTHONPATH=" + user_source, sys.executable, "-c", health_script,
                server, profile_version, public_a, generation,
                "granted" if granted else "revoked", prefix=peer))

        healthy = check_client_health(True)
        assert healthy["state"] == "data_path_verified"
        assert healthy["best"] == server
        assert sum(value is not None for value in healthy["samples"]) >= 2

        assert client.delete(grant, headers=admin).status_code == 204
        with pytest.raises(LabIssuanceError):
            lab_client_parameters(db, addition, observation_bytes, signing_public, **options)
        revocations = client.get("/v1/admin/revocations", headers=admin)
        assert revocations.status_code == 200
        revocation = revocations.json()[0]
        assert revocation["intent_id"] == intent and revocation["revision"] == 2
        removal = sign({"version": 1, "intent_id": intent, "server_id": server,
                        "revision": revocation["revision"], "action": "remove",
                        "public_key": public_b, "expires_at": int(time.time()) + 120})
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
        # Even with a deliberately stale grant list, actual failed tunnel
        # probes must not reuse a cached successful recommendation.
        failed = check_client_health(True)
        assert failed["state"] == "probe_failed"
        assert failed["samples"] == [None, None, None]
        assert failed["best"] is None
        revoked = check_client_health(False)
        assert revoked["best"] is None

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
