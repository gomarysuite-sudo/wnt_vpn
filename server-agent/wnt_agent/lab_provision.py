"""Fixed-topology lab only: verify a signed add, never provision a real VPS.

This module deliberately has no CLI, controller endpoint, remote transport,
persistent configuration writer, or general-purpose interface/address input.
The caller must serialize this lab with removal operations.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .core import AgentError, _run, _uuid, canonical, canonical_base64, load_json

WG = "/usr/bin/wg"
IP = "/usr/sbin/ip"
LAB_INTERFACE = "labwg0"
LAB_ADDRESS = "198.51.100.2/32"
FIELDS = {"version", "intent_id", "server_id", "revision", "action",
          "public_key", "allowed_ip", "expires_at"}


def verify_add(blob, trusted_pem, server_id, *, now=None):
    envelope = load_json(blob)
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise AgentError("Invalid lab addition envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != FIELDS:
        raise AgentError("Invalid lab addition fields")
    signature = canonical_base64(envelope["signature"], 64)
    try:
        key = serialization.load_pem_public_key(trusted_pem)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError()
        key.verify(signature, canonical(payload))
    except (TypeError, ValueError, InvalidSignature):
        raise AgentError("Invalid lab addition signature") from None
    if (type(payload["version"]) is not int or payload["version"] != 1
            or type(payload["revision"]) is not int or payload["revision"] != 1
            or payload["action"] != "add" or payload["allowed_ip"] != LAB_ADDRESS
            or _uuid(payload["server_id"]) != _uuid(server_id)):
        raise AgentError("Unapproved lab addition")
    _uuid(payload["intent_id"])
    if not any(canonical_base64(payload["public_key"], 32)):
        raise AgentError("Invalid peer key")
    current = int(time.time()) if now is None else int(now)
    expiry = payload["expires_at"]
    if type(expiry) is not int or not current <= expiry <= current + 300:
        raise AgentError("Expired or overlong lab addition")
    return payload


def _check_topology():
    if (os.environ.get("WNT_TRAFFIC_LAB") != "1" or os.geteuid() != 0
            or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino):
        raise AgentError("Disposable traffic namespace required")
    links = json.loads(_run(subprocess.run, [IP, "-j", "link", "show"]))
    if {link["ifname"] for link in links} != {"lo", "labunder0", LAB_INTERFACE}:
        raise AgentError("Unexpected lab topology")
    for args in ([IP, "route", "show", "default"], [IP, "-6", "route", "show", "default"]):
        if _run(subprocess.run, args).strip():
            raise AgentError("Default route forbidden in provisioning lab")


def apply_add(blob, trusted_pem, server_id, removal_ledger, *, execute=False):
    """Add exactly one lab peer, once; refuse any existing removal ledger.

    No endpoint is supplied: WireGuard learns the initiating client's endpoint.
    No OS address, route, DNS, interface or private key is modified here.
    """
    payload = verify_add(blob, trusted_pem, server_id)
    if execute is not True:
        return "validated_only"
    _check_topology()
    ledger = Path(removal_ledger)
    if not ledger.is_absolute():
        raise AgentError("Absolute lab ledger path required")
    # Any prior removal state, even a symlink or empty file, blocks addition.
    # This deliberately conservative gate is not a production replay ledger.
    try:
        ledger.lstat()
    except FileNotFoundError:
        pass
    else:
        raise AgentError("Lab addition blocked by existing removal state")
    if _run(subprocess.run, [WG, "show", LAB_INTERFACE, "peers"]).strip():
        raise AgentError("Lab interface already has peers")
    if payload["expires_at"] < int(time.time()):
        raise AgentError("Lab addition expired")
    _run(subprocess.run, [WG, "set", LAB_INTERFACE, "peer", payload["public_key"],
                          "allowed-ips", LAB_ADDRESS])
    listing = _run(subprocess.run, [WG, "show", LAB_INTERFACE, "allowed-ips"]).split()
    if listing != [payload["public_key"], LAB_ADDRESS]:
        raise AgentError("Unexpected live lab peer state")
    return "lab_peer_observed_only"


def observe_add(blob, trusted_pem, server_id, removal_ledger, node_signer):
    """Sign a fresh observation of the exact lab peer and server public key.

    Only actual kernel state is read. No private interface key, packet data
    or caller-supplied observation is accepted. This is not a traffic test.
    """
    payload = verify_add(blob, trusted_pem, server_id)
    if not isinstance(node_signer, Ed25519PrivateKey):
        raise AgentError("Laboratory node signer required")
    controller = serialization.load_pem_public_key(trusted_pem)
    raw = lambda key: key.public_bytes(serialization.Encoding.Raw,
                                       serialization.PublicFormat.Raw)
    if raw(controller) == raw(node_signer.public_key()):
        raise AgentError("Separate laboratory node identity required")
    _check_topology()
    ledger = Path(removal_ledger)
    if not ledger.is_absolute():
        raise AgentError("Absolute lab ledger path required")
    try:
        ledger.lstat()
    except FileNotFoundError:
        pass
    else:
        raise AgentError("Observation blocked by existing removal state")
    listing = _run(subprocess.run, [WG, "show", LAB_INTERFACE, "allowed-ips"]).split()
    if listing != [payload["public_key"], LAB_ADDRESS]:
        raise AgentError("Expected peer not observed")
    server_key = _run(subprocess.run, [WG, "show", LAB_INTERFACE, "public-key"]).strip()
    if not any(canonical_base64(server_key, 32)) or server_key == payload["public_key"]:
        raise AgentError("Invalid observed server public key")
    if _run(subprocess.run, [WG, "show", LAB_INTERFACE, "listen-port"]).strip() != "51820":
        raise AgentError("Unexpected laboratory listen port")
    now = int(time.time())
    if now > payload["expires_at"]:
        raise AgentError("Lab addition expired before observation")
    receipt = {
        "version": 1,
        "kind": "lab_peer_add_observation",
        "status": "lab_peer_observed_only",
        "intent_id": payload["intent_id"],
        "server_id": payload["server_id"],
        "revision": 1,
        "public_key": payload["public_key"],
        "allowed_ip": LAB_ADDRESS,
        "server_public_key": server_key,
        "job_sha256": hashlib.sha256(blob).hexdigest(),
        "observed_at": now,
        "expires_at": min(now + 60, payload["expires_at"]),
    }
    return canonical({"payload": receipt, "signature": base64.b64encode(
        node_signer.sign(canonical(receipt))).decode("ascii")})
