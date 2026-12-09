"""Real localhost mTLS handshake tests. No VPS, no live VPN or privileged changes."""
import base64
import datetime
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib import error, request
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from wnt_agent.core import canonical, MAX_JSON_BYTES
from wnt_agent.pull import PullError, fetch_verified_job, read_pinned_controller_key, write_fetched_job


NODE = str(uuid4())
PEER_KEY = base64.b64encode(b"\x23" * 32).decode()


def pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _x509_name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def issue_certificate(ca_key, ca_cert, label, public_key, eku, *, dns=None):
    utc = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
        .subject_name(_x509_name(label))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(utc - datetime.timedelta(days=1))
        .not_valid_after(utc + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if dns:
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]),
                                  critical=False)
    return cert.sign(ca_key, hashes.SHA256())


def _protected_write(root, name, data):
    path = root / name
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return str(path)


@pytest.fixture
def tls_material(tmp_path):
    os.chmod(tmp_path, 0o700)
    utc = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (x509.CertificateBuilder()
        .subject_name(_x509_name("WNT isolated test CA"))
        .issuer_name(_x509_name("WNT isolated test CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(utc - datetime.timedelta(days=1))
        .not_valid_after(utc + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256()))
    server_key = ec.generate_private_key(ec.SECP256R1())
    client_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = issue_certificate(ca_key, ca_cert, "localhost", server_key.public_key(),
                                    ExtendedKeyUsageOID.SERVER_AUTH, dns="localhost")
    client_cert = issue_certificate(ca_key, ca_cert, "test-node", client_key.public_key(),
                                    ExtendedKeyUsageOID.CLIENT_AUTH)
    materials = {
        "ca": _protected_write(tmp_path, "ca.pem", ca_cert.public_bytes(serialization.Encoding.PEM)),
        "server": _protected_write(tmp_path, "server.pem", server_cert.public_bytes(serialization.Encoding.PEM)),
        "server_key": _protected_write(tmp_path, "server-key.pem", pem_key(server_key)),
        "client": _protected_write(tmp_path, "client.pem", client_cert.public_bytes(serialization.Encoding.PEM)),
        "client_key": _protected_write(tmp_path, "client-key.pem", pem_key(client_key)),
    }
    rogue_ca = ec.generate_private_key(ec.SECP256R1())
    rogue_cert = (x509.CertificateBuilder().subject_name(_x509_name("Other CA"))
        .issuer_name(_x509_name("Other CA")).public_key(rogue_ca.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(utc - datetime.timedelta(days=1))
        .not_valid_after(utc + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(rogue_ca, hashes.SHA256()))
    materials["other_ca"] = _protected_write(tmp_path, "other-ca.pem",
                                      rogue_cert.public_bytes(serialization.Encoding.PEM))
    return materials


@pytest.fixture
def controller_signer():
    private = Ed25519PrivateKey.generate()
    pub = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, pub


def signed_job(private, *, server_id=NODE, now=None):
    now = int(time.time()) if now is None else now
    payload = {
        "version": 1, "intent_id": str(uuid4()), "server_id": server_id,
        "revision": 4, "action": "remove", "public_key": PEER_KEY,
        "expires_at": now + 90,
    }
    return canonical({
        "payload": payload,
        "signature": base64.b64encode(private.sign(canonical(payload))).decode("ascii"),
    })


class DispatcherHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append({
            "path": self.path,
            "peer_cert": self.connection.getpeercert(binary_form=True),
        })
        body = self.server.response_body
        self.send_response(self.server.response_status)
        for key, value in self.server.response_headers.items():
            self.send_header(key, value)
        if "Content-Length" not in self.server.response_headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

    def log_message(self, fmt, *args):
        pass


@pytest.fixture
def dispatch_server(tls_material):
    servers = []

    def start(body=b"", status=200, headers=None):
        srv = HTTPServer(("127.0.0.1", 0), DispatcherHandler)
        srv.response_body = body
        srv.response_status = status
        srv.response_headers = ({"Content-Type": "application/json"} if headers is None else headers)
        srv.requests = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls_material["server"], tls_material["server_key"])
        ctx.load_verify_locations(cafile=tls_material["ca"])
        ctx.verify_mode = ssl.CERT_REQUIRED  # Reject clients without a trusted certificate.
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        worker = threading.Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        servers.append((srv, worker))
        return f"https://localhost:{srv.server_port}", srv

    try:
        yield start
    finally:
        for srv, worker in servers:
            srv.shutdown()
            worker.join(timeout=3)
            srv.server_close()


def fetch(url, material, pubkey, *, node=NODE, **kw):
    return fetch_verified_job(url, node, material["ca"], material["client"],
                              material["client_key"], pubkey, **kw)


def test_localhost_mtls_verified_job_and_save(dispatch_server, tls_material,
                                             controller_signer, tmp_path):
    private, pub = controller_signer
    message = signed_job(private)
    url, server = dispatch_server(message)
    result = fetch(url, tls_material, pub)
    assert result[0] == message
    assert result[1].server_id == NODE
    assert server.requests == [{"path": f"/v1/agent/{NODE}/next",
                                 "peer_cert": server.requests[0]["peer_cert"]}]
    assert server.requests[0]["peer_cert"]
    target = tmp_path / "removal.json"
    assert write_fetched_job(target, result) is True
    assert target.read_bytes() == message
    assert target.stat().st_mode & 0o777 == 0o600
    with pytest.raises(PullError):
        write_fetched_job(target, result)
    assert target.read_bytes() == message


def test_no_job_http_204_is_not_a_command(dispatch_server, tls_material, controller_signer, tmp_path):
    _, pub = controller_signer
    url, _ = dispatch_server(status=204, headers={})
    result = fetch(url, tls_material, pub)
    assert result is None
    target = tmp_path / "nothing.json"
    assert write_fetched_job(target, result) is False
    assert not target.exists()


def test_server_certificate_must_match_localhost(dispatch_server, tls_material, controller_signer):
    private, pub = controller_signer
    url, _ = dispatch_server(signed_job(private))
    bad_url = url.replace("localhost", "127.0.0.1")
    with pytest.raises(PullError, match="unavailable"):
        fetch(bad_url, tls_material, pub)


def test_server_must_chain_to_exact_private_ca(dispatch_server, tls_material, controller_signer):
    private, pub = controller_signer
    url, _ = dispatch_server(signed_job(private))
    wrong = {**tls_material, "ca": tls_material["other_ca"]}
    with pytest.raises(PullError, match="unavailable"):
        fetch(url, wrong, pub)


def test_client_cert_is_mandatory_at_tls_boundary(dispatch_server, tls_material, controller_signer):
    private, _ = controller_signer
    url, srv = dispatch_server(signed_job(private))
    ctx = ssl.create_default_context(cafile=tls_material["ca"])
    with pytest.raises((error.URLError, ssl.SSLError, OSError)):
        request.urlopen(url + f"/v1/agent/{NODE}/next", context=ctx, timeout=2)
    assert not srv.requests  # No HTTP request reached the handler.


def test_signed_job_for_another_node_rejected(dispatch_server, tls_material, controller_signer):
    private, pub = controller_signer
    url, _ = dispatch_server(signed_job(private, server_id=str(uuid4())))
    with pytest.raises(PullError, match="another VPS"):
        fetch(url, tls_material, pub)


def test_controller_signature_must_match_pinned_key(dispatch_server, tls_material, controller_signer):
    private, _ = controller_signer
    url, _ = dispatch_server(signed_job(private))
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(PullError, match="Untrusted"):
        fetch(url, tls_material, wrong)


@pytest.mark.parametrize("bad_response,headers", [
    (b"x" * (MAX_JSON_BYTES + 1), {"Content-Type": "application/json"}),
    (b'{"key":"value"}', {"Content-Type": "text/plain"}),
    (b'{"key":"value"}', {"Content-Type": "application/json", "Content-Encoding": "gzip"}),
    (b'{"key":"value"}', {"Content-Type": "application/json", "Content-Length": "99999999"}),
])
def test_bad_dispatch_responses_fail_closed(dispatch_server, tls_material,
                                            controller_signer, bad_response, headers):
    _, pub = controller_signer
    url, _ = dispatch_server(bad_response, headers=headers)
    with pytest.raises(PullError):
        fetch(url, tls_material, pub)


def test_redirect_is_never_followed(dispatch_server, tls_material, controller_signer):
    _, pub = controller_signer
    url, server = dispatch_server(status=302, headers={"Location": "https://example.com/steal"})
    with pytest.raises(PullError):
        fetch(url, tls_material, pub)
    assert len(server.requests) == 1


@pytest.mark.parametrize("url", [
    "http://localhost:9000", "https://user:pass@localhost:9000",
    "https://localhost:9000/a", "https://localhost:9000/?x=1",
    "https://localhost:9000/#fragment", "https://localhost:65536",
    "file:///etc/passwd", "ftp://localhost/file",
])
def test_insecure_transport_origins_rejected(url, tls_material, controller_signer):
    _, pub = controller_signer
    with pytest.raises(PullError):
        fetch(url, tls_material, pub)


def test_mtls_key_and_dir_permissions_enforced(dispatch_server, tls_material,
                                                controller_signer, tmp_path):
    private, pub = controller_signer
    url, srv = dispatch_server(signed_job(private))
    os.chmod(tls_material["client_key"], 0o644)
    with pytest.raises(PullError, match="Unsafe"):
        fetch(url, tls_material, pub)
    os.chmod(tls_material["client_key"], 0o600)
    symlink = tmp_path / "linked.pem"
    symlink.symlink_to(tls_material["client_key"])
    with pytest.raises(PullError, match="Unsafe"):
        fetch(url, {**tls_material, "client_key": str(symlink)}, pub)
    assert srv.requests == []


def test_no_proxy_credentials_used(monkeypatch, dispatch_server, tls_material, controller_signer):
    private, pub = controller_signer
    url, _ = dispatch_server(signed_job(private))
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    assert fetch(url, tls_material, pub)[1].server_id == NODE


def test_pinned_job_signing_public_key_requires_protected_file(tmp_path, controller_signer):
    _, pub = controller_signer
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "controller.pem"
    path.write_bytes(pub)
    os.chmod(path, 0o600)
    assert read_pinned_controller_key(path) == pub
    os.chmod(path, 0o666)
    with pytest.raises(PullError, match="Unsafe"):
        read_pinned_controller_key(path)
    os.chmod(path, 0o600)
    link = tmp_path / "controller-link.pem"
    link.symlink_to(path)
    with pytest.raises(PullError):
        read_pinned_controller_key(link)
    path.write_bytes(b"x" * 4097)
    with pytest.raises(PullError, match="too large"):
        read_pinned_controller_key(path)
