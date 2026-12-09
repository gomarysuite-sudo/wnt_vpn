"""Loopback-only experimental mTLS dispatcher for pre-signed removal jobs.

A narrow HTTPS service, not a production control-plane endpoint. The signer
runs offline: dispatcher never holds the controller's signing PRIVATE key.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import ssl
import stat
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .db import PeerIntent
from .agent_receipts import ReceiptError
from .node_identity import import_with_pinned_identity


MAX_JOB_BYTES = 16384
HEX_FINGERPRINT = re.compile(r"[a-f0-9]{64}\Z")
PAYLOAD_FIELDS = frozenset({
    "version", "intent_id", "server_id", "revision", "action", "public_key", "expires_at"
})


class DispatchError(Exception):
    """Opaque policy, authenticity or local storage failure."""


class ForbiddenNode(DispatchError):
    """A client's TLS identity is not enrolled for this requested node."""


def _uuid(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise DispatchError("Invalid node identity") from None
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DispatchError("Duplicate JSON field")
        result[key] = value
    return result


def _no_constants(_value):
    raise DispatchError("Invalid JSON numeric value")


def _parse(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_JOB_BYTES:
        raise DispatchError("Invalid staged job size")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_no_constants)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise DispatchError("Invalid staged job JSON") from None


def load_node_fingerprints(raw):
    """Operator-only mapping: UUID to SHA256 of the DER client TLS certificate."""
    policy = _parse(raw)
    if (not isinstance(policy, dict) or set(policy) != {"version", "nodes"}
            or type(policy["version"]) is not int or policy["version"] != 1):
        raise DispatchError("Invalid TLS client allowlist")
    nodes = policy["nodes"]
    if not isinstance(nodes, dict) or not nodes or len(nodes) > 100:
        raise DispatchError("Invalid TLS client allowlist size")
    fingerprints = set()
    for node_id, fingerprint in nodes.items():
        _uuid(node_id)
        if not isinstance(fingerprint, str) or not HEX_FINGERPRINT.fullmatch(fingerprint):
            raise DispatchError("Invalid certificate fingerprint")
        if fingerprint in fingerprints:
            raise DispatchError("One client certificate may not identify multiple VPS nodes")
        fingerprints.add(fingerprint)
    return dict(nodes)


def _protected_directory(path):
    if not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW"):
        raise DispatchError("Private POSIX staging required")
    root = Path(path)
    if not root.is_absolute():
        raise DispatchError("Absolute stage directory required")
    try:
        entry = os.lstat(root)
        if (not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid()
                or entry.st_mode & 0o077):
            raise DispatchError("Unsafe staged job directory")
    except OSError:
        raise DispatchError("Staged job directory unavailable") from None
    return root


def _read_staged(root, node_id):
    """No client-provided path fragments; symlinks and unsafe files refused."""
    path = root / (node_id + ".json")
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        raise DispatchError("Staged job unavailable") from None
    try:
        entry = os.fstat(fd)
        if (not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.geteuid()
                or entry.st_mode & 0o077 or entry.st_size > MAX_JOB_BYTES):
            raise DispatchError("Unsafe staged job file")
        raw = os.read(fd, MAX_JOB_BYTES + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > MAX_JOB_BYTES:
        raise DispatchError("Invalid staged job")
    return raw


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _validate_job(raw, controller_public_pem, node_id, *, now):
    envelope = _parse(raw)
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise DispatchError("Invalid command envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS:
        raise DispatchError("Invalid command fields")
    signature = envelope["signature"]
    if not isinstance(signature, str) or not signature.isascii():
        raise DispatchError("Invalid command signature")
    try:
        decoded = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError):
        raise DispatchError("Invalid command signature") from None
    if len(decoded) != 64 or base64.b64encode(decoded).decode("ascii") != signature:
        raise DispatchError("Invalid command signature")
    try:
        verification_key = serialization.load_pem_public_key(controller_public_pem)
    except (ValueError, TypeError):
        raise DispatchError("Untrusted controller signing key") from None
    if not isinstance(verification_key, Ed25519PublicKey):
        raise DispatchError("Invalid controller signing key type")
    try:
        verification_key.verify(decoded, _canonical(payload))
    except InvalidSignature:
        raise DispatchError("Invalid staged job signature") from None

    if type(payload["version"]) is not int or payload["version"] != 1:
        raise DispatchError("Unexpected job version")
    if payload["action"] != "remove":
        raise DispatchError("Only signed removals may be dispatched")
    _uuid(payload["server_id"])
    _uuid(payload["intent_id"])
    if payload["server_id"] != node_id:
        raise DispatchError("Staged job addressed to another VPS")
    if type(payload["revision"]) is not int or payload["revision"] <= 0:
        raise DispatchError("Invalid job revision")
    if type(payload["expires_at"]) is not int:
        raise DispatchError("Invalid job expiry")
    if not now <= payload["expires_at"] <= now + 300:
        raise DispatchError("Expired or overlong job")
    public_key = payload["public_key"]
    if not isinstance(public_key, str) or not public_key.isascii():
        raise DispatchError("Invalid peer key")
    try:
        decoded_key = base64.b64decode(public_key, validate=True)
    except (binascii.Error, ValueError):
        raise DispatchError("Invalid peer key") from None
    if (len(decoded_key) != 32 or not any(decoded_key)
            or base64.b64encode(decoded_key).decode("ascii") != public_key):
        raise DispatchError("Invalid peer key")
    return payload


class StagedJobDispatcher:
    """Read-only backend checks current desired removals before any delivery."""

    def __init__(self, db, staging_directory, allowed_client_certs, controller_public_key_pem):
        self.db = db
        self.staging_directory = _protected_directory(staging_directory)
        if not isinstance(allowed_client_certs, dict) or not allowed_client_certs:
            raise DispatchError("No enrolled mTLS client certificates")
        self.allowed_client_certs = load_node_fingerprints(
            _canonical({"version": 1, "nodes": allowed_client_certs}))
        self.controller_public_key_pem = controller_public_key_pem

    def authorize_node(self, node_id, peer_cert_der):
        """Require BOTH TLS client authentication and per-node exact cert binding."""
        _uuid(node_id)
        if not isinstance(peer_cert_der, bytes) or not peer_cert_der:
            raise ForbiddenNode("Client certificate required")
        expected = self.allowed_client_certs.get(node_id)
        observed = hashlib.sha256(peer_cert_der).hexdigest()
        if expected is None or not hmac.compare_digest(expected, observed):
            raise ForbiddenNode("Client certificate not registered for VPS")

    def get_for_node(self, node_id, peer_cert_der, *, now=None):
        """Return signed removal bytes or None. Never send a job to another node."""
        self.authorize_node(node_id, peer_cert_der)
        raw = _read_staged(self.staging_directory, node_id)
        if raw is None:
            return None
        timestamp = int(time.time()) if now is None else int(now)
        payload = _validate_job(raw, self.controller_public_key_pem, node_id, now=timestamp)
        with self.db.session() as session:
            intent = session.get(PeerIntent, payload["intent_id"])
            if (not intent or intent.server_id != node_id
                    or intent.public_key != payload["public_key"]
                    or intent.desired_action != "remove"
                    or intent.revision != payload["revision"]):
                raise DispatchError("Staged job no longer matches desired state")
        return raw

    def import_node_receipt(self, node_id, peer_cert_der, signed_receipt, *, now=None):
        """Trust separate Ed25519 receipt key pinned to the same TLS-authenticated node."""
        self.authorize_node(node_id, peer_cert_der)
        return import_with_pinned_identity(self.db, signed_receipt, node_id, now=now)


class _DispatchHandler(BaseHTTPRequestHandler):
    server_version = "WNT-Test-Dispatcher"
    protocol_version = "HTTP/1.0"

    def _reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        if data:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_GET(self):
        prefix = "/v1/agent/"
        suffix = "/next"
        if not self.path.startswith(prefix) or not self.path.endswith(suffix):
            return self._reply(404)
        node_id = self.path[len(prefix):-len(suffix)]
        try:
            cert = self.connection.getpeercert(binary_form=True)
            signed = self.server.dispatcher.get_for_node(node_id, cert)
        except ForbiddenNode:
            return self._reply(403)
        except DispatchError:
            return self._reply(503)
        except Exception:
            # Never include stored VPN identifiers, stack traces or credentials.
            return self._reply(503)
        if signed is None:
            return self._reply(204)
        return self._reply(200, signed)

    def do_POST(self):
        prefix = "/v1/agent/"
        suffix = "/receipts"
        if not self.path.startswith(prefix) or not self.path.endswith(suffix):
            return self._reply(404)
        node_id = self.path[len(prefix):-len(suffix)]
        try:
            cert = self.connection.getpeercert(binary_form=True)
            self.server.dispatcher.authorize_node(node_id, cert)
        except ForbiddenNode:
            return self._reply(403)
        except DispatchError:
            return self._reply(503)
        except Exception:
            return self._reply(503)

        # Strict framing. No chunked, compressed, missing, or duplicate length.
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isascii() or
                not lengths[0].isdigit() or self.headers.get("Transfer-Encoding") or
                self.headers.get("Content-Encoding", "identity").lower() != "identity"):
            return self._reply(400)
        size = int(lengths[0])
        if size <= 0 or size > MAX_JOB_BYTES:
            return self._reply(413)
        if self.headers.get("Content-Type", "").strip().lower() != "application/json":
            return self._reply(415)
        try:
            self.connection.settimeout(4.0)
            raw = self.rfile.read(size)
        except (OSError, TimeoutError):
            return self._reply(400)
        if len(raw) != size:
            return self._reply(400)
        try:
            recorded = self.server.dispatcher.import_node_receipt(node_id, cert, raw)
        except ForbiddenNode:
            return self._reply(403)
        except ReceiptError:
            # Includes stale, forged, replayed and expired receipts: fail closed.
            return self._reply(409)
        except Exception:
            return self._reply(503)
        result = json.dumps(recorded, sort_keys=True, separators=(",", ":")).encode("ascii")
        return self._reply(201, result)

    def log_message(self, format, *args):
        # No IPs, peer IDs or full URLs are logged by this test dispatcher.
        pass


class LoopbackMTLSDispatcher(HTTPServer):
    """Explicitly loopback-only; do not make available on public interfaces."""

    def __init__(self, dispatcher, ca_cert, server_cert, server_key, port=0,
                 bind_host="127.0.0.1"):
        if bind_host != "127.0.0.1":
            raise DispatchError("Test dispatcher must bind to loopback only")
        if type(port) is not int or not 0 <= port <= 65535:
            raise DispatchError("Invalid test server port")
        super().__init__((bind_host, port), _DispatchHandler)
        try:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.options |= ssl.OP_NO_COMPRESSION
            tls.load_verify_locations(cafile=str(ca_cert))
            tls.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
            self.socket = tls.wrap_socket(self.socket, server_side=True)
        except (ValueError, OSError, ssl.SSLError):
            self.server_close()
            raise DispatchError("Unable to configure test-only mTLS listener") from None
        self.dispatcher = dispatcher
