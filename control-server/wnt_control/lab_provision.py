"""Offline issuance for the fixed, disposable WireGuard traffic laboratory.

This is not a production issuer or an HTTP endpoint. The caller must supply
a disposable controller database and an ephemeral laboratory signing key.
"""
import base64
import hashlib
import hmac
import json
import os
import time
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import ValidationError
from sqlalchemy import select

from .agent_receipts import ReceiptError, _decode_b64, _unique_pairs, _invalid_constant
from .db import Device, Grant, NodeIdentity, PeerIntent, Server, User
from .schemas import PeerRegistration

LAB_ENDPOINT = "192.0.2.1"
LAB_PORT = 51820
LAB_ADDRESS = "198.51.100.2/32"
LAB_TTL_SECONDS = 120


class LabIssuanceError(Exception):
    """Sanitized laboratory authorization error."""


def _identifier(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError):
        raise LabIssuanceError("Invalid laboratory identifier") from None
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def issue_lab_add(db, signer, *, intent_id, expected_server_id, expected_account_id,
                  confirmed=False):
    """Sign only a currently authorized revision-1 intent on the fixed lab server.

    No private peer key, client configuration, endpoint override, arbitrary IP
    allocation, remote dispatch, or applied-state claim is returned. A signed
    envelope is a short-lived snapshot, not a durable authorization lease.
    The isolated lab caller must serialize issuance, application and removal.
    """
    if os.environ.get("WNT_CONTROLLER_PROVISION_LAB") != "1" or confirmed is not True:
        raise LabIssuanceError("Explicit laboratory issuance required")
    if not isinstance(signer, Ed25519PrivateKey):
        raise LabIssuanceError("Laboratory Ed25519 signer required")
    intent_id = _identifier(intent_id)
    expected_server_id = _identifier(expected_server_id)
    expected_account_id = _identifier(expected_account_id)

    with db.session.begin() as s:
        payload = _authorized_payload(s, intent_id, expected_server_id, expected_account_id)
        payload["expires_at"] = int(time.time()) + LAB_TTL_SECONDS
        signature = base64.b64encode(signer.sign(_canonical(payload))).decode("ascii")
        return _canonical({"payload": payload, "signature": signature})


def _authorized_payload(s, intent_id, expected_server_id, expected_account_id):
    intent = s.get(PeerIntent, intent_id, with_for_update=True)
    if (intent is None or intent.server_id != expected_server_id
            or intent.desired_action != "add" or intent.revision != 1):
        raise LabIssuanceError("No matching pending laboratory peer")
    server = s.get(Server, expected_server_id)
    device = s.get(Device, intent.device_id)
    account = s.get(User, expected_account_id)
    if (server is None or server.enabled is not True
            or server.protocol != "wireguard" or server.endpoint != LAB_ENDPOINT
            or server.port != LAB_PORT):
        raise LabIssuanceError("Fixed WireGuard laboratory server required")
    if (device is None or device.enabled is not True
            or device.user_id != expected_account_id
            or device.platform not in ("windows", "android")):
        raise LabIssuanceError("Laboratory device not authorized")
    if (account is None or account.enabled is not True or account.role != "user"
            or s.get(Grant, (expected_account_id, expected_server_id)) is None):
        raise LabIssuanceError("Laboratory account not authorized")
    # A fixed single address cannot safely serve multiple peer intents.
    # Fail closed even when another intent is already marked for removal.
    peers = list(s.scalars(select(PeerIntent.id).where(
        PeerIntent.server_id == expected_server_id).limit(2)))
    if peers != [intent.id]:
        raise LabIssuanceError("Laboratory server requires exactly one peer intent")
    try:
        key = PeerRegistration(public_key=intent.public_key).public_key
    except ValidationError:
        raise LabIssuanceError("Invalid stored peer identity") from None

    return {
        "version": 1,
        "intent_id": intent.id,
        "server_id": intent.server_id,
        "revision": 1,
        "action": "add",
        "public_key": key,
        "allowed_ip": LAB_ADDRESS,
    }


def _signed_payload(blob, pem):
    if not isinstance(blob, bytes) or not 1 <= len(blob) <= 16384:
        raise LabIssuanceError("Invalid signed laboratory document size")
    try:
        envelope = json.loads(blob.decode("utf-8"), object_pairs_hook=_unique_pairs,
                              parse_constant=_invalid_constant)
        if (not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}
                or not isinstance(envelope["payload"], dict)):
            raise ValueError()
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError()
        key.verify(_decode_b64(envelope["signature"], 64), _canonical(envelope["payload"]))
        return envelope["payload"], key
    except (ValueError, TypeError, UnicodeError, InvalidSignature, ReceiptError):
        raise LabIssuanceError("Invalid signed laboratory document") from None


def verify_lab_observation(db, job, observation, controller_pem, *,
                           intent_id, expected_server_id, expected_account_id,
                           confirmed=False):
    """Check a short-lived live observation, without persisting or issuing a config.

    The caller must supply the independently trusted laboratory controller
    key. The node key is taken only from the existing pinned registry.
    The laboratory caller serializes all operations; this check is not an
    authorization lease or a guarantee of continued availability.
    """
    if os.environ.get("WNT_CONTROLLER_PROVISION_LAB") != "1" or confirmed is not True:
        raise LabIssuanceError("Explicit laboratory observation check required")
    intent_id = _identifier(intent_id)
    expected_server_id = _identifier(expected_server_id)
    expected_account_id = _identifier(expected_account_id)
    payload, controller_key = _signed_payload(job, controller_pem)
    with db.session.begin() as s:
        expected = _authorized_payload(s, intent_id, expected_server_id, expected_account_id)
        now = int(time.time())
        expiry = payload.get("expires_at")
        if (type(expiry) is not int or not now <= expiry <= now + LAB_TTL_SECONDS
                or _canonical(payload) != _canonical({**expected, "expires_at": expiry})):
            raise LabIssuanceError("Stale or mismatched laboratory addition")
        identity = s.get(NodeIdentity, expected_server_id)
        if identity is None or identity.enabled is not True:
            raise LabIssuanceError("Trusted laboratory node identity required")
        receipt, node_key = _signed_payload(observation, identity.public_key_pem.encode("ascii"))
        raw = lambda key: key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if hmac.compare_digest(raw(controller_key), raw(node_key)):
            raise LabIssuanceError("Separate laboratory node identity required")
        observed = receipt.get("observed_at")
        receipt_expiry = receipt.get("expires_at")
        server_key = receipt.get("server_public_key")
        if (type(observed) is not int or type(receipt_expiry) is not int
                or not observed <= now <= receipt_expiry
                or receipt_expiry != min(observed + 60, expiry)
                or observed < expiry - LAB_TTL_SECONDS):
            raise LabIssuanceError("Stale laboratory observation")
        try:
            server_key = PeerRegistration(public_key=server_key).public_key
        except ValidationError:
            raise LabIssuanceError("Invalid observed laboratory server key") from None
        expected_receipt = {
            "version": 1, "kind": "lab_peer_add_observation",
            "status": "lab_peer_observed_only", "intent_id": intent_id,
            "server_id": expected_server_id, "revision": 1,
            "public_key": expected["public_key"], "allowed_ip": LAB_ADDRESS,
            "server_public_key": server_key, "job_sha256": hashlib.sha256(job).hexdigest(),
            "observed_at": observed, "expires_at": receipt_expiry,
        }
        if (server_key == expected["public_key"]
                or _canonical(receipt) != _canonical(expected_receipt)):
            raise LabIssuanceError("Observation does not match laboratory addition")
        return {"intent_id": intent_id, "server_id": expected_server_id,
                "status": "lab_peer_observed_only",
                "server_public_key": server_key, "observed_at": observed}


def lab_client_parameters(db, job, observation, controller_pem, *,
                          intent_id, expected_server_id, expected_account_id,
                          confirmed=False):
    """Return public parameters for the fixed isolated IPv4 lab only.

    Reverify both signed documents and current authorization on every call.
    Never accept arbitrary endpoint, routing directives or a private key.
    No internet/default route, DNS, production configuration or lease.
    """
    observed = verify_lab_observation(
        db, job, observation, controller_pem, intent_id=intent_id,
        expected_server_id=expected_server_id,
        expected_account_id=expected_account_id, confirmed=confirmed)
    return {
        "kind": "wireguard_isolated_lab_v1",
        "intent_id": observed["intent_id"],
        "server_id": observed["server_id"],
        "server_public_key": observed["server_public_key"],
        "endpoint": LAB_ENDPOINT,
        "port": LAB_PORT,
        "client_address": LAB_ADDRESS,
        "allowed_ip": "198.51.100.1/32",
    }
