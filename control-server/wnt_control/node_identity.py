"""Offline trust-on-provision node identity registry for signed VPS receipts."""
import hashlib
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .db import NodeIdentity, Server, now
from .agent_receipts import ReceiptError, import_signed_receipt


class NodeIdentityError(Exception):
    """Sanitized operator-facing provisioning error."""


def enroll_node_identity(db, server_id, pinned_public_key_pem):
    """Pin exactly one Ed25519 public key to an existing WireGuard/AWG server.

    This is an offline operator action. No HTTP enrollment path is exposed.
    """
    try:
        if not isinstance(server_id, str) or str(UUID(server_id)) != server_id:
            raise ValueError()
    except (ValueError, AttributeError):
        raise NodeIdentityError("Invalid VPN server identifier") from None
    if not isinstance(pinned_public_key_pem, bytes) or len(pinned_public_key_pem) > 1024:
        raise NodeIdentityError("Invalid public key")
    try:
        key = serialization.load_pem_public_key(pinned_public_key_pem)
    except (ValueError, TypeError):
        raise NodeIdentityError("Invalid public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise NodeIdentityError("Ed25519 public key required")
    canonical = key.public_bytes(serialization.Encoding.PEM,
                                 serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(
        key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).hexdigest()
    try:
        with db.session.begin() as s:
            server = s.get(Server, server_id)
            if not server or server.protocol not in ("amneziawg", "wireguard"):
                raise NodeIdentityError("Compatible VPN server not found")
            if s.get(NodeIdentity, server_id):
                raise NodeIdentityError("VPS identity already pinned; rotation requires review")
            if s.scalar(select(NodeIdentity.server_id).where(
                    NodeIdentity.fingerprint == fingerprint)):
                raise NodeIdentityError("Public key already pinned to another VPS")
            s.add(NodeIdentity(server_id=server_id, public_key_pem=canonical.decode("ascii"),
                               fingerprint=fingerprint, enabled=True,
                               registered_at=now()))
        return {"server_id": server_id, "fingerprint": fingerprint, "enabled": True}
    except IntegrityError:
        raise NodeIdentityError("Pinned VPS identity already exists") from None


def import_with_pinned_identity(db, signed_receipt, server_id, *, now=None):
    """Never use key material supplied by the untrusted signed receipt."""
    with db.session() as s:
        identity = s.get(NodeIdentity, server_id)
        if not identity or not identity.enabled:
            raise ReceiptError("Trusted VPS identity not registered")
        pem = identity.public_key_pem.encode("ascii")
    return import_signed_receipt(db, signed_receipt, pem, server_id, now=now)
