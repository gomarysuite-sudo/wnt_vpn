"""Import signed agent observations without claiming permanent VPN access revocation.

This deliberately has no public HTTP endpoint or outbound network transport.
The operator pins the expected node's Ed25519 public key out-of-band.
"""
import base64
import binascii
import hashlib
import json
import time
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.exc import IntegrityError

from .db import AgentReceipt, PeerIntent


class ReceiptError(Exception):
    """Sanitized errors without untrusted receipt contents."""


FIELDS = frozenset({
    "version", "kind", "intent_id", "server_id", "revision",
    "public_key", "status", "observed_at", "expires_at",
})
STATUSES = frozenset({
    "removed_from_live_interface", "already_absent_from_live_interface",
})


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError("Duplicate receipt field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ReceiptError("Invalid receipt value")


def _uuid(value):
    if not isinstance(value, str):
        raise ReceiptError("Invalid receipt identity")
    try:
        if str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise ReceiptError("Invalid receipt identity") from None
    return value


def _decode_b64(value, size):
    if not isinstance(value, str) or not value.isascii():
        raise ReceiptError("Invalid receipt encoding")
    try:
        content = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ReceiptError("Invalid receipt encoding") from None
    if len(content) != size or base64.b64encode(content).decode("ascii") != value:
        raise ReceiptError("Invalid receipt encoding")
    return content


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def verify_receipt(signed_bytes, pinned_public_key_pem, expected_server_id, *, now=None):
    """Verify cryptographic node identity, schema, expiry and strict server binding."""
    _uuid(expected_server_id)
    if not isinstance(signed_bytes, bytes) or len(signed_bytes) > 16384:
        raise ReceiptError("Invalid receipt size")
    try:
        envelope = json.loads(signed_bytes.decode("utf-8"),
                              object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReceiptError("Invalid receipt JSON") from None
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise ReceiptError("Invalid receipt envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != FIELDS:
        raise ReceiptError("Invalid receipt fields")
    signature = _decode_b64(envelope["signature"], 64)
    try:
        public_key = serialization.load_pem_public_key(pinned_public_key_pem)
    except (TypeError, ValueError):
        raise ReceiptError("Invalid pinned agent key") from None
    if not isinstance(public_key, Ed25519PublicKey):
        raise ReceiptError("Unsupported pinned agent key")
    try:
        public_key.verify(signature, _canonical(payload))
    except InvalidSignature:
        raise ReceiptError("Receipt signature invalid") from None

    if type(payload["version"]) is not int or payload["version"] != 1:
        raise ReceiptError("Unsupported receipt version")
    if payload["kind"] != "live_peer_removal_receipt":
        raise ReceiptError("Unexpected receipt kind")
    _uuid(payload["intent_id"])
    _uuid(payload["server_id"])
    if payload["server_id"] != expected_server_id:
        raise ReceiptError("Receipt signed for another node")
    if type(payload["revision"]) is not int or payload["revision"] < 1:
        raise ReceiptError("Invalid receipt revision")
    peer_key = _decode_b64(payload["public_key"], 32)
    if not any(peer_key):
        raise ReceiptError("Invalid peer identity")
    if not isinstance(payload["status"], str) or payload["status"] not in STATUSES:
        raise ReceiptError("Unsuccessful or dry-run receipt")
    observed = payload["observed_at"]
    expires = payload["expires_at"]
    if type(observed) is not int or type(expires) is not int:
        raise ReceiptError("Invalid receipt timestamps")
    current = int(time.time()) if now is None else int(now)
    if not (observed - 30 <= current <= expires) or expires != observed + 300:
        raise ReceiptError("Receipt expired or timestamp invalid")
    return payload


def import_signed_receipt(db, signed_bytes, pinned_public_key_pem,
                          expected_server_id, *, now=None):
    """Record an agent's signed live-interface observation, not durable revocation."""
    payload = verify_receipt(signed_bytes, pinned_public_key_pem, expected_server_id, now=now)
    fingerprint = hashlib.sha256(signed_bytes).hexdigest()
    current = int(time.time()) if now is None else int(now)
    try:
        with db.session.begin() as s:
            # PostgreSQL locks the intent for consistent revision checking.
            intent = s.get(PeerIntent, payload["intent_id"], with_for_update=True)
            if (not intent or intent.server_id != payload["server_id"]
                    or intent.public_key != payload["public_key"]
                    or intent.desired_action != "remove"
                    or intent.revision != payload["revision"]):
                raise ReceiptError("Receipt is stale or does not match pending removal")
            key = (intent.id, intent.revision)
            if s.get(AgentReceipt, key):
                raise ReceiptError("Receipt for this revision already imported")
            record = AgentReceipt(
                intent_id=intent.id,
                revision=intent.revision,
                server_id=intent.server_id,
                receipt_sha256=fingerprint,
                result_status=payload["status"],
                observed_at=payload["observed_at"],
                imported_at=current,
            )
            s.add(record)
        return {
            "intent_id": payload["intent_id"],
            "server_id": payload["server_id"],
            "revision": payload["revision"],
            "status": "live_removal_observed_only",
            "result_status": payload["status"],
        }
    except IntegrityError:
        raise ReceiptError("Receipt already imported or database conflict") from None
