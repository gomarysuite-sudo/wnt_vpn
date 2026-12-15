"""Offline export of the current persisted P2P policy, not enforcement evidence."""
import base64
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .agent_export import ExportError, _canonical, _valid_uuid
from .db import Server

DOMAIN = b"WNT-P2P-POLICY-v1\x00"


def sign_p2p_policy(db, server_id, private_key_pem, *, timestamp=None, ttl=120):
    if not _valid_uuid(server_id):
        raise ExportError("Invalid server identifier")
    if type(ttl) is not int or not 1 <= ttl <= 300:
        raise ExportError("Invalid policy lifetime")
    if not isinstance(private_key_pem, bytes) or not 1 <= len(private_key_pem) <= 8192:
        raise ExportError("Invalid signing key")
    try:
        key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (TypeError, ValueError):
        raise ExportError("Invalid signing key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ExportError("Ed25519 signing key required")
    current = int(time.time()) if timestamp is None else timestamp
    if type(current) is not int or not 0 <= current <= 2**63 - 301:
        raise ExportError("Invalid signing time")
    with db.session() as session:
        server = session.get(Server, server_id)
        if server is None or not server.enabled:
            raise ExportError("Server unavailable")
        if (type(server.p2p_revision) is not int
                or not 0 <= server.p2p_revision <= 2147483647
                or type(server.block_p2p) is not bool):
            raise ExportError("Invalid stored policy")
        payload = {"version": 1, "action": "p2p-policy", "server_id": server_id,
                   "revision": server.p2p_revision, "block_p2p": server.block_p2p,
                   "issued_at": current, "expires_at": current + ttl}
    signature = key.sign(DOMAIN + _canonical(payload))
    return _canonical({"payload": payload, "signature": base64.b64encode(signature).decode("ascii")}) + b"\n"
