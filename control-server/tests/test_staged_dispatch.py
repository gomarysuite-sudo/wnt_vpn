"""Disposable localhost mTLS tests for staged removal dispatch. No real VPS."""
import datetime
import hashlib
import json
import os
import threading
import time
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from wnt_agent.pull import PullError, fetch_verified_job
from wnt_control.agent_export import sign_pending_removal
from wnt_control.db import Base, Database, Device, PeerIntent, Server, User
from wnt_control.staged_dispatch import (
    DispatchError, ForbiddenNode, LoopbackMTLSDispatcher, StagedJobDispatcher,
    load_node_fingerprints,
)


def name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def write_private(folder, filename, data):
    dest = folder / filename
    dest.write_bytes(data)
    os.chmod(dest, 0o600)
    return str(dest)


def private_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def issue(ca_key, ca, key, common_name, eku, *, san=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(ca.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if san:
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return cert.sign(ca_key, hashes.SHA256())


@pytest.fixture
def env(tmp_path):
    os.chmod(tmp_path, 0o700)
    db = Database("sqlite:///" + str(tmp_path / "dispatcher-test.db"))
    db.initialize()
    user_id, device_id, server_id, intent_id = (str(uuid4()) for _ in range(4))
    import base64
    key = base64.b64encode(b"\x33" * 32).decode()
    with db.session.begin() as s:
        s.add(User(id=user_id, username="dispatch-owner", password_hash="dummy", role="user"))
        s.flush()
        s.add(Server(id=server_id, name="Test VPS", region="DE", endpoint="192.0.2.10",
                     port=51820, protocol="amneziawg"))
        s.add(Device(id=device_id, user_id=user_id, platform="android"))
        s.flush()
        s.add(PeerIntent(id=intent_id, server_id=server_id, device_id=device_id,
                         public_key=key, revision=2, desired_action="remove"))
    signing = Ed25519PrivateKey.generate()
    signing_key = private_pem(signing)
    signing_pub = signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    utc = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(name("WNT test private CA"))
        .issuer_name(name("WNT test private CA")).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(utc - datetime.timedelta(days=1))
        .not_valid_after(utc + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256()))
    server_key = ec.generate_private_key(ec.SECP256R1())
    client_key = ec.generate_private_key(ec.SECP256R1())
    other_client_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = issue(ca_key, ca, server_key, "localhost", ExtendedKeyUsageOID.SERVER_AUTH,
                        san="localhost")
    client_cert = issue(ca_key, ca, client_key, "VPS A", ExtendedKeyUsageOID.CLIENT_AUTH)
    other_cert = issue(ca_key, ca, other_client_key, "VPS B", ExtendedKeyUsageOID.CLIENT_AUTH)
    ca_path = write_private(tmp_path, "ca.pem", ca.public_bytes(serialization.Encoding.PEM))
    server_path = write_private(tmp_path, "server.pem", server_cert.public_bytes(serialization.Encoding.PEM))
    server_key_path = write_private(tmp_path, "server-key.pem", private_pem(server_key))
    client_path = write_private(tmp_path, "client.pem", client_cert.public_bytes(serialization.Encoding.PEM))
    client_key_path = write_private(tmp_path, "client-key.pem", private_pem(client_key))
    other_path = write_private(tmp_path, "other-client.pem", other_cert.public_bytes(serialization.Encoding.PEM))
    other_key_path = write_private(tmp_path, "other-client-key.pem", private_pem(other_client_key))

    root = tmp_path / "staged"
    root.mkdir(mode=0o700)
    client_fingerprint = hashlib.sha256(client_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    details = {
        "db": db, "server_id": server_id, "intent_id": intent_id,
        "public_key": key, "signer_pem": signing_key, "signer_pub": signing_pub,
        "client_der": client_cert.public_bytes(serialization.Encoding.DER),
        "other_der": other_cert.public_bytes(serialization.Encoding.DER),
        "fingerprint": client_fingerprint, "stage": root, "ca": ca_path,
        "server_cert": server_path, "server_key": server_key_path,
        "client_cert": client_path, "client_key": client_key_path,
        "other_cert": other_path, "other_key": other_key_path,
    }
    yield details
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()


def stage_job(env, *, timestamp=None, server_id=None):
    now = int(time.time()) if timestamp is None else timestamp
    signed = sign_pending_removal(env["db"], env["intent_id"], env["signer_pem"],
                                  timestamp=now, ttl=120)
    target = env["stage"] / (env["server_id"] + ".json")
    target.write_bytes(signed)
    os.chmod(target, 0o600)
    return target


@pytest.fixture
def live_server():
    running = []

    def start(env, *, fingerprints=None):
        config = {env["server_id"]: env["fingerprint"]} if fingerprints is None else fingerprints
        dispatcher = StagedJobDispatcher(
            env["db"], env["stage"], config, env["signer_pub"])
        listener = LoopbackMTLSDispatcher(
            dispatcher, env["ca"], env["server_cert"], env["server_key"], port=0)
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        running.append((listener, thread))
        return f"https://localhost:{listener.server_port}", listener

    try:
        yield start
    finally:
        for listener, thread in running:
            listener.shutdown()
            thread.join(timeout=3)
            listener.server_close()


def pull(env, origin, *, node_id=None, other_cert=False):
    return fetch_verified_job(
        origin, env["server_id"] if node_id is None else node_id,
        env["ca"],
        env["other_cert"] if other_cert else env["client_cert"],
        env["other_key"] if other_cert else env["client_key"],
        env["signer_pub"],
    )


def test_staged_signed_remove_delivered_only_to_authorized_node(env, live_server):
    raw_path = stage_job(env)
    origin, _ = live_server(env)
    fetched = pull(env, origin)
    assert fetched is not None
    assert fetched[0] == raw_path.read_bytes()
    assert fetched[1].intent_id == env["intent_id"]
    assert fetched[1].server_id == env["server_id"]
    assert fetched[1].revision == 2
    # Dispatch never executes a peer operation or deletes the queued command.
    assert raw_path.exists()
    with env["db"].session() as s:
        assert s.get(PeerIntent, env["intent_id"]).desired_action == "remove"


def test_empty_staging_returns_no_job(env, live_server):
    origin, _ = live_server(env)
    assert pull(env, origin) is None


def test_same_ca_but_wrong_client_cert_forbidden(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    # TLS handshake succeeds because both certificates use the same test CA.
    # Authorization still fails because the exact DER fingerprint differs.
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin, other_cert=True)


def test_wrong_node_id_for_same_client_cert_is_forbidden(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin, node_id=str(uuid4()))


def test_stale_intent_is_not_delivered(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    with env["db"].session.begin() as s:
        s.get(PeerIntent, env["intent_id"]).revision += 1
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin)


def test_reenabled_intent_is_not_delivered(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    with env["db"].session.begin() as s:
        s.get(PeerIntent, env["intent_id"]).desired_action = "add"
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin)


def test_expired_signed_job_not_delivered(env, live_server):
    stage_job(env, timestamp=int(time.time()) - 400)
    origin, _ = live_server(env)
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin)


def test_staged_job_tamper_is_not_delivered(env, live_server):
    path = stage_job(env)
    changed = json.loads(path.read_bytes())
    changed["payload"]["revision"] = 3
    path.write_text(json.dumps(changed))
    os.chmod(path, 0o600)
    origin, _ = live_server(env)
    with pytest.raises(PullError, match="unavailable"):
        pull(env, origin)


def test_local_staging_symlink_rejected(env):
    path = stage_job(env)
    real = env["stage"] / "real-job.json"
    real.write_bytes(path.read_bytes())
    os.chmod(real, 0o600)
    path.unlink()
    path.symlink_to(real)
    dispatcher = StagedJobDispatcher(env["db"], env["stage"],
                                    {env["server_id"]: env["fingerprint"]},
                                    env["signer_pub"])
    with pytest.raises(DispatchError):
        dispatcher.get_for_node(env["server_id"], env["client_der"])


def test_reject_unsafe_staging_directory_and_files(env):
    path = stage_job(env)
    dispatcher = StagedJobDispatcher(env["db"], env["stage"],
                                    {env["server_id"]: env["fingerprint"]},
                                    env["signer_pub"])
    os.chmod(path, 0o644)
    with pytest.raises(DispatchError):
        dispatcher.get_for_node(env["server_id"], env["client_der"])
    os.chmod(path, 0o600)
    os.chmod(env["stage"], 0o755)
    try:
        with pytest.raises(DispatchError):
            StagedJobDispatcher(env["db"], env["stage"],
                                {env["server_id"]: env["fingerprint"]},
                                env["signer_pub"])
    finally:
        os.chmod(env["stage"], 0o700)


def test_certificate_fingerprint_allowlist_is_strict(env):
    id2 = str(uuid4())
    with pytest.raises(DispatchError, match="multiple VPS"):
        load_node_fingerprints(json.dumps({"version": 1, "nodes": {
            env["server_id"]: env["fingerprint"],
            id2: env["fingerprint"],
        }}).encode())
    with pytest.raises(DispatchError, match="fingerprint"):
        load_node_fingerprints(json.dumps({"version": 1, "nodes": {
            env["server_id"]: "not-a-fingerprint",
        }}).encode())
    dispatcher = StagedJobDispatcher(env["db"], env["stage"],
                                    {env["server_id"]: env["fingerprint"]},
                                    env["signer_pub"])
    with pytest.raises(ForbiddenNode):
        dispatcher.get_for_node(id2, env["client_der"])
    with pytest.raises(ForbiddenNode):
        dispatcher.get_for_node(env["server_id"], env["other_der"])


def test_cannot_bind_test_dispatch_to_public_network(env):
    dispatcher = StagedJobDispatcher(env["db"], env["stage"],
                                    {env["server_id"]: env["fingerprint"]},
                                    env["signer_pub"])
    with pytest.raises(DispatchError, match="loopback"):
        LoopbackMTLSDispatcher(dispatcher, env["ca"], env["server_cert"],
                               env["server_key"], bind_host="0.0.0.0")


# Signed receipt upload exercises real localhost mutual TLS, signed VPS
# observations, database-pinned Ed25519 verification, and replay rejection.

from urllib import error, request

from wnt_agent.core import VerifiedRemoval
from wnt_agent.receipt import sign_live_removal_receipt
from wnt_agent.upload import UploadError, read_signed_receipt, upload_signed_receipt
from wnt_control.db import AgentReceipt
from wnt_control.node_identity import enroll_node_identity


def _receipt_for_node(env, *, private_signer=None, pinned_signer=None,
                      status="removed_from_live_interface"):
    node_signer = private_signer or Ed25519PrivateKey.generate()
    if pinned_signer is None:
        pinned_signer = node_signer
    pinned = pinned_signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    enroll_node_identity(env["db"], env["server_id"], pinned)
    now = int(time.time())
    job = VerifiedRemoval(
        env["intent_id"], env["server_id"], 2, env["public_key"], now + 120)
    receipt = sign_live_removal_receipt(
        job, {"intent_id": env["intent_id"], "revision": 2, "status": status},
        private_pem(node_signer), now=now)
    path = env["stage"].parent / "signed-receipt.json"
    path.write_bytes(receipt)
    os.chmod(path, 0o600)
    return path


def _upload(env, origin, receipt_path, *, wrong_cert=False):
    return upload_signed_receipt(
        origin, env["server_id"], env["ca"],
        env["other_cert"] if wrong_cert else env["client_cert"],
        env["other_key"] if wrong_cert else env["client_key"], receipt_path)


def test_real_mtls_signed_receipt_delivery_and_database_ack(env, live_server):
    receipt = _receipt_for_node(env)
    origin, _ = live_server(env)
    result = _upload(env, origin, receipt)
    assert result == {
        "intent_id": env["intent_id"],
        "server_id": env["server_id"],
        "revision": 2,
        "status": "live_removal_observed_only",
        "result_status": "removed_from_live_interface",
    }
    with env["db"].session() as session:
        recorded = session.get(AgentReceipt, (env["intent_id"], 2))
        assert recorded is not None
        assert recorded.server_id == env["server_id"]
        # A receipt is only a signed observation, not durable peer revocation.
        assert session.get(PeerIntent, env["intent_id"]).desired_action == "remove"


def test_replayed_signed_receipt_is_rejected_without_new_record(env, live_server):
    receipt = _receipt_for_node(env)
    origin, _ = live_server(env)
    assert _upload(env, origin, receipt)["status"] == "live_removal_observed_only"
    with pytest.raises(UploadError, match="rejected"):
        _upload(env, origin, receipt)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is not None


def test_node_certificate_must_match_uploaded_vps_receipt(env, live_server):
    receipt = _receipt_for_node(env)
    origin, _ = live_server(env)
    with pytest.raises(UploadError, match="rejected"):
        _upload(env, origin, receipt, wrong_cert=True)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_signed_receipt_from_wrong_ed25519_node_rejected(env, live_server):
    private_signer = Ed25519PrivateKey.generate()
    trusted_signer = Ed25519PrivateKey.generate()
    receipt = _receipt_for_node(env, private_signer=private_signer,
                                pinned_signer=trusted_signer)
    origin, _ = live_server(env)
    with pytest.raises(UploadError, match="rejected"):
        _upload(env, origin, receipt)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


@pytest.mark.parametrize("change", ["revision", "action", "public_key"])
def test_stale_or_reenabled_intent_rejects_receipt(env, live_server, change):
    receipt = _receipt_for_node(env)
    origin, _ = live_server(env)
    with env["db"].session.begin() as s:
        intent = s.get(PeerIntent, env["intent_id"])
        if change == "revision":
            intent.revision = 3
        elif change == "action":
            intent.desired_action = "add"
        else:
            import base64
            intent.public_key = base64.b64encode(b"\x56" * 32).decode()
    with pytest.raises(UploadError, match="rejected"):
        _upload(env, origin, receipt)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_receipt_file_permissions_and_symlink_are_checked_before_network(env, live_server):
    receipt = _receipt_for_node(env)
    origin, _ = live_server(env)
    os.chmod(receipt, 0o644)
    with pytest.raises(UploadError, match="securely"):
        _upload(env, origin, receipt)
    os.chmod(receipt, 0o600)
    link = env["stage"].parent / "signed-receipt-symlink.json"
    link.symlink_to(receipt)
    with pytest.raises(UploadError):
        _upload(env, origin, link)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_receipt_cannot_be_submitted_under_another_server_id(env, live_server):
    receipt = _receipt_for_node(env)
    with pytest.raises(UploadError):
        upload_signed_receipt(
            "https://localhost:443", str(uuid4()), env["ca"],
            env["client_cert"], env["client_key"], receipt)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_oversized_receipt_rejected_before_http(env, live_server):
    receipt = _receipt_for_node(env)
    receipt.write_bytes(b"x" * 16385)
    os.chmod(receipt, 0o600)
    origin, _ = live_server(env)
    with pytest.raises(UploadError):
        _upload(env, origin, receipt)
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_http_upload_rejects_oversized_body_and_wrong_media_type(env, live_server):
    from wnt_agent.pull import _tls_context
    origin, _ = live_server(env)
    tls = _tls_context(env["ca"], env["client_cert"], env["client_key"])
    opener = request.build_opener(
        request.ProxyHandler({}), request.HTTPSHandler(context=tls))
    url = origin + f"/v1/agent/{env['server_id']}/receipts"
    # The dispatcher rejects oversized declarations and unsupported media
    # before reading the body. Wait for that response after sending just
    # the headers: sending a body concurrently with the intentional close
    # races TLS shutdown and can produce BrokenPipeError on the client.
    # This still requires the precise HTTP rejection, not a transport error.
    from http.client import HTTPSConnection
    from urllib.parse import urlsplit
    target = urlsplit(url)
    for size, media, code in (
        (16385, "application/json", 413),
        (2, "text/plain", 415),
    ):
        connection = HTTPSConnection(target.hostname, target.port,
                                     context=tls, timeout=5)
        try:
            connection.putrequest("POST", target.path)
            connection.putheader("Content-Type", media)
            connection.putheader("Content-Length", str(size))
            connection.endheaders()
            with connection.getresponse() as response:
                assert response.status == code
                assert response.getheader("Content-Length") == "0"
                assert response.read() == b""
        finally:
            connection.close()

    # A correctly framed but invalid receipt still exercises the actual
    # upload and must reach the receipt validator.
    req = request.Request(url, data=b"{}", method="POST",
                          headers={"Content-Type": "application/json"})
    with pytest.raises(error.HTTPError) as caught:
        opener.open(req, timeout=5)
    assert caught.value.code == 409


# Opt-in one-shot workflow exercises the complete existing localhost mTLS
# round-trip without real WireGuard tools, a VPS, or production credentials.

import subprocess

from wnt_agent.core import LocalInterface
from wnt_agent.cycle import CycleError, run_once
from wnt_control.db import AgentReceipt
from wnt_control.node_identity import enroll_node_identity


class TestOnlyWG:
    def __init__(self, peers=(), *, fail=False):
        self.peers = set(peers)
        self.calls = []
        self.fail = fail

    def __call__(self, command, **kwargs):
        assert kwargs["shell"] is False
        self.calls.append(command)
        if self.fail:
            return subprocess.CompletedProcess(command, 1, stdout="", stderr="SECRET")
        if command[1] == "show":
            assert command == ["/usr/bin/awg", "show", "awg0", "peers"]
            return subprocess.CompletedProcess(
                command, 0, stdout="\n".join(sorted(self.peers)))
        assert command[1] == "set"
        assert command[2:4] == ["awg0", "peer"]
        assert command[-1] == "remove"
        self.peers.discard(command[-2])
        return subprocess.CompletedProcess(command, 0, stdout="")


def _cycle(env, origin, runner, *, execute=False,
           acknowledged=False, private_pem=None, output=None, policy=None):
    if policy is None:
        policy = {env["server_id"]: LocalInterface("awg0", "/usr/bin/awg")}
    return run_once(
        origin, env["server_id"], env["ca"], env["client_cert"],
        env["client_key"], env["signer_pub"], policy,
        env["stage"].parent / "one-shot-state.sqlite",
        execute=execute, acknowledge_test_only=acknowledged,
        node_private_pem=private_pem, receipt_output=output,
        runner=runner)


def _node_signer(env):
    signer = Ed25519PrivateKey.generate()
    private = private_pem(signer)
    public = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    enroll_node_identity(env["db"], env["server_id"], public)
    return private


def test_one_shot_complete_signed_live_removal_and_mtls_ack(env, live_server):
    staged = stage_job(env)
    receipt_signer = _node_signer(env)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    receipt_output = env["stage"].parent / "one-shot-ack.json"
    result = _cycle(env, origin, fake, execute=True, acknowledged=True,
                    private_pem=receipt_signer, output=receipt_output)
    assert result["status"] == "live_removal_observed_only"
    assert result["controller_ack"] and result["receipt_saved"]
    assert result["executed"] is True
    assert receipt_output.stat().st_mode & 0o777 == 0o600
    assert not fake.peers
    assert [command[1] for command in fake.calls] == ["show", "set", "show"]
    assert staged.exists()  # Dispatcher deliberately does NOT mutate staged jobs.
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is not None
        assert session.get(PeerIntent, env["intent_id"]).desired_action == "remove"
    assert (env["stage"].parent / "one-shot-state.sqlite").exists()


def test_one_shot_is_dry_run_by_default_and_never_uses_wg(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    result = _cycle(env, origin, fake)
    assert result["status"] == "validated_only"
    assert result["executed"] is False
    assert not fake.calls
    assert env["public_key"] in fake.peers
    assert not (env["stage"].parent / "one-shot-state.sqlite").exists()
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_one_shot_no_job_does_not_execute(env, live_server):
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    assert _cycle(env, origin, fake)["status"] == "no_signed_removal"
    assert not fake.calls


def test_one_shot_requires_explicit_test_execute_opt_in(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    signer = _node_signer(env)
    outfile = env["stage"].parent / "will-not-exist.json"
    with pytest.raises(CycleError, match="approval"):
        _cycle(env, origin, fake, execute=True, private_pem=signer, output=outfile)
    assert not outfile.exists()
    assert not fake.calls


def test_one_shot_rejects_nonlocal_controller_even_with_execute_permission(env):
    fake = TestOnlyWG([env["public_key"]])
    with pytest.raises(CycleError, match="localhost"):
        _cycle(env, "https://vpn.example.com", fake)
    assert not fake.calls


def test_one_shot_refuses_unallowlisted_vps_before_wg(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    signer = _node_signer(env)
    outfile = env["stage"].parent / "unallowlisted.json"
    with pytest.raises(CycleError, match="removal refused"):
        _cycle(env, origin, fake, execute=True, acknowledged=True,
               private_pem=signer, output=outfile, policy={})
    assert not outfile.exists()
    assert not fake.calls


def test_one_shot_failing_wg_never_signs_receipt(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]], fail=True)
    signer = _node_signer(env)
    outfile = env["stage"].parent / "failure.json"
    with pytest.raises(CycleError, match="removal refused"):
        _cycle(env, origin, fake, execute=True, acknowledged=True,
               private_pem=signer, output=outfile)
    assert not outfile.exists()
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_one_shot_untrusted_receipt_key_preserves_outbox_for_manual_retry(env, live_server):
    stage_job(env)
    node_signer = Ed25519PrivateKey.generate()
    wrong_trust = Ed25519PrivateKey.generate()
    trust_pem = wrong_trust.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    enroll_node_identity(env["db"], env["server_id"], trust_pem)
    origin, _ = live_server(env)
    fake = TestOnlyWG([env["public_key"]])
    outbox = env["stage"].parent / "retry-signed.json"
    with pytest.raises(CycleError, match="saved but not acknowledged"):
        _cycle(env, origin, fake, execute=True, acknowledged=True,
               private_pem=private_pem(node_signer), output=outbox)
    assert outbox.exists()
    assert outbox.stat().st_mode & 0o777 == 0o600
    assert not fake.peers
    with env["db"].session() as session:
        assert session.get(AgentReceipt, (env["intent_id"], 2)) is None


def test_one_shot_output_collision_blocks_wg_before_removal(env, live_server):
    stage_job(env)
    origin, _ = live_server(env)
    signer = _node_signer(env)
    existing = env["stage"].parent / "do-not-overwrite.json"
    existing.write_text("original")
    os.chmod(existing, 0o600)
    fake = TestOnlyWG([env["public_key"]])
    with pytest.raises(CycleError, match="overwrite"):
        _cycle(env, origin, fake, execute=True, acknowledged=True,
               private_pem=signer, output=existing)
    assert existing.read_text() == "original"
    assert not fake.calls
