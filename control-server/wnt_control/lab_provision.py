"""Offline issuance for the fixed, disposable WireGuard traffic laboratory.

This is not a production issuer or an HTTP endpoint. The caller must supply
a disposable controller database and an ephemeral laboratory signing key.
"""
import base64
import json
import os
import time
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from sqlalchemy import select

from .db import Device, Grant, PeerIntent, Server, User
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
