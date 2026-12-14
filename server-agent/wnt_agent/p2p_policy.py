"""Validate a signed desired P2P policy and prepare an offline candidate."""
from dataclasses import dataclass
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .core import AgentError, _uuid, load_json, canonical, canonical_base64
from .p2p_plan import render_plan

DOMAIN = b"WNT-P2P-POLICY-v1\x00"
FIELDS = {"version", "action", "server_id", "revision", "block_p2p", "issued_at", "expires_at"}


@dataclass(frozen=True)
class VerifiedPolicy:
    server_id: str
    revision: int
    block_p2p: bool
    expires_at: int


def verify_policy(blob, trusted_public_key_pem, *, expected_server_id, now=None):
    _uuid(expected_server_id)
    envelope = load_json(blob)
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise AgentError("Invalid P2P envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != FIELDS:
        raise AgentError("Invalid P2P payload")
    signature = canonical_base64(envelope["signature"], 64)
    try:
        key = serialization.load_pem_public_key(trusted_public_key_pem)
    except (TypeError, ValueError):
        raise AgentError("Invalid P2P signing key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise AgentError("Invalid P2P signing key")
    try:
        key.verify(signature, DOMAIN + canonical(payload))
    except InvalidSignature:
        raise AgentError("Invalid P2P signature") from None
    if type(payload["version"]) is not int or payload["version"] != 1 or payload["action"] != "p2p-policy":
        raise AgentError("Unsupported P2P command")
    server = _uuid(payload["server_id"])
    if server != expected_server_id:
        raise AgentError("P2P policy belongs to another server")
    revision, block = payload["revision"], payload["block_p2p"]
    if type(revision) is not int or not 0 <= revision <= 2147483647 or type(block) is not bool:
        raise AgentError("Invalid P2P revision or flag")
    current = int(time.time()) if now is None else now
    issued, expiry = payload["issued_at"], payload["expires_at"]
    if (type(current) is not int or current < 0 or type(issued) is not int
            or type(expiry) is not int or not 0 <= issued <= current < expiry
            or not 1 <= expiry - issued <= 300):
        raise AgentError("Expired or invalid P2P policy lifetime")
    return VerifiedPolicy(server, revision, block, expiry)


def prepare_signed_plan(blob, trusted_public_key_pem, *, expected_server_id,
                        local_policy, reserved_mark, classifier_ready, previous=None, now=None):
    """Previous is trusted local (revision, block) state; no persistence here.

    Do not use this function to install a firewall. The installer must load
    and lock durable local revision state and reverify expiry at application.
    """
    policy = verify_policy(blob, trusted_public_key_pem, expected_server_id=expected_server_id, now=now)
    if previous is not None:
        if (type(previous) is not tuple or len(previous) != 2
                or type(previous[0]) is not int or not 0 <= previous[0] <= 2147483647
                or type(previous[1]) is not bool):
            raise AgentError("Invalid trusted P2P revision state")
        if policy.revision < previous[0] or (policy.revision == previous[0] and policy.block_p2p != previous[1]):
            raise AgentError("Stale or conflicting P2P revision")
    return render_plan(policy.server_id, policy.revision, policy.block_p2p, local_policy,
                       reserved_mark=reserved_mark, classifier_ready=classifier_ready)
