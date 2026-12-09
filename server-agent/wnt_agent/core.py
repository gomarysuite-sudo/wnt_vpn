"""Verify short-lived controller signatures and remove ONLY allowlisted live peers.

No network listener, SSH, shell, peer addition, configuration rewrites or secret-key handling.
An accepted command affects the running WireGuard/AmneziaWG interface only.
"""
import base64
import binascii
import json
import re
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


MAX_JSON_BYTES = 16384
ALLOWED_TOOLS = frozenset({
    "/usr/bin/wg", "/usr/local/bin/wg", "/usr/bin/awg", "/usr/local/bin/awg",
})
INTERFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")
JOB_KEYS = frozenset({"version", "intent_id", "server_id", "revision", "action", "public_key", "expires_at"})
ENVELOPE_KEYS = frozenset({"payload", "signature"})


class AgentError(Exception):
    """Sanitized errors; never include command stderr or untrusted JSON."""


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise AgentError("Duplicate JSON field")
        out[key] = value
    return out


def _invalid_constant(_):
    raise AgentError("Invalid JSON numeric value")


def load_json(blob, max_bytes=MAX_JSON_BYTES):
    if not isinstance(blob, bytes) or len(blob) > max_bytes:
        raise AgentError("Invalid document size")
    try:
        return json.loads(blob.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_invalid_constant)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AgentError("Invalid JSON") from None


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def canonical_base64(value, expected_bytes):
    if not isinstance(value, str) or not value.isascii():
        raise AgentError("Invalid encoded value")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise AgentError("Invalid encoded value") from None
    if len(data) != expected_bytes or base64.b64encode(data).decode("ascii") != value:
        raise AgentError("Invalid encoded value")
    return data


def _uuid(value):
    if not isinstance(value, str):
        raise AgentError("Invalid identifier")
    try:
        if str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise AgentError("Invalid identifier") from None
    return value


@dataclass(frozen=True)
class VerifiedRemoval:
    intent_id: str
    server_id: str
    revision: int
    public_key: str
    expires_at: int


def verify_job(envelope_bytes, trusted_public_key_pem, *, now=None):
    """Verify Ed25519 signature over a canonical JSON payload before any execution."""
    envelope = load_json(envelope_bytes)
    if not isinstance(envelope, dict) or set(envelope) != ENVELOPE_KEYS:
        raise AgentError("Invalid envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != JOB_KEYS:
        raise AgentError("Invalid payload fields")
    signature = canonical_base64(envelope["signature"], 64)
    try:
        public_key = serialization.load_pem_public_key(trusted_public_key_pem)
    except (TypeError, ValueError):
        raise AgentError("Untrusted signing key") from None
    if not isinstance(public_key, Ed25519PublicKey):
        raise AgentError("Unsupported signing key")
    try:
        public_key.verify(signature, canonical(payload))
    except InvalidSignature:
        raise AgentError("Invalid signature") from None

    if type(payload["version"]) is not int or payload["version"] != 1:
        raise AgentError("Unsupported command version")
    if payload["action"] != "remove":
        raise AgentError("Only peer removal is allowed")
    intent_id = _uuid(payload["intent_id"])
    server_id = _uuid(payload["server_id"])
    revision = payload["revision"]
    expires_at = payload["expires_at"]
    if type(revision) is not int or revision < 1:
        raise AgentError("Invalid revision")
    if type(expires_at) is not int:
        raise AgentError("Invalid expiry")
    current = int(time.time()) if now is None else int(now)
    if expires_at < current or expires_at > current + 300:
        raise AgentError("Expired or overlong command")
    key = canonical_base64(payload["public_key"], 32)
    if not any(key):
        raise AgentError("Invalid peer key")
    return VerifiedRemoval(intent_id, server_id, revision, payload["public_key"], expires_at)


@dataclass(frozen=True)
class LocalInterface:
    interface: str
    tool: str


def load_policy(blob):
    """Policy is provisioned locally by the operator; it must not come from a job."""
    obj = load_json(blob)
    if not isinstance(obj, dict) or set(obj) != {"version", "servers"} or type(obj["version"]) is not int or obj["version"] != 1:
        raise AgentError("Invalid local policy")
    servers = obj["servers"]
    if not isinstance(servers, dict) or not servers or len(servers) > 100:
        raise AgentError("Invalid server allowlist")
    allowed = {}
    for server_id, config in servers.items():
        _uuid(server_id)
        if not isinstance(config, dict) or set(config) != {"tool", "interface"}:
            raise AgentError("Invalid interface mapping")
        tool, interface = config["tool"], config["interface"]
        if not isinstance(tool, str) or tool not in ALLOWED_TOOLS:
            raise AgentError("Unapproved executable")
        if not isinstance(interface, str) or not INTERFACE_RE.fullmatch(interface):
            raise AgentError("Invalid interface name")
        allowed[server_id] = LocalInterface(interface, tool)
    return allowed


def _run(runner, args):
    try:
        result = runner(args, shell=False, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=8, check=False,
                        env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise AgentError("WireGuard tool unavailable or timed out") from None
    if result.returncode != 0:
        raise AgentError("WireGuard tool operation failed")
    if not isinstance(result.stdout, str) or len(result.stdout) > 131072:
        raise AgentError("Unexpected tool output")
    return result.stdout


def _peer_is_present(runner, interface, tool, public_key):
    listing = _run(runner, [tool, "show", interface, "peers"])
    return public_key in listing.split()


def apply_removal(job, local_policy, state_db, *, execute=False,
                  runner=subprocess.run, now=None):
    """Apply a verified removal to a LIVE interface only; never claim durable revocation."""
    if not isinstance(job, VerifiedRemoval):
        raise AgentError("Unsigned command is forbidden")
    if job.server_id not in local_policy:
        raise AgentError("Server not authorized on this agent")
    interface = local_policy[job.server_id]
    if not isinstance(interface, LocalInterface):
        raise AgentError("Invalid interface mapping")
    if interface.tool not in ALLOWED_TOOLS or not INTERFACE_RE.fullmatch(interface.interface):
        raise AgentError("Unapproved local operation")
    timestamp = int(time.time()) if now is None else int(now)
    if job.expires_at < timestamp:
        raise AgentError("Command expired")
    if not execute:
        return {"intent_id": job.intent_id, "revision": job.revision, "status": "validated_only"}

    path = Path(state_db)
    if not path.is_absolute() or not path.parent.is_dir():
        raise AgentError("State database requires an existing absolute directory")
    try:
        with sqlite3.connect(str(path), timeout=15) as conn:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("""CREATE TABLE IF NOT EXISTS applied_removals (
                intent_id TEXT PRIMARY KEY, server_id TEXT NOT NULL,
                public_key TEXT NOT NULL, revision INTEGER NOT NULL,
                applied_at INTEGER NOT NULL)""")
            conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT server_id, public_key, revision FROM applied_removals WHERE intent_id = ?",
                (job.intent_id,),
            ).fetchone()
            if row and (row[0] != job.server_id or row[1] != job.public_key):
                raise AgentError("Conflicting signed identity for intent")
            if row and row[2] > job.revision:
                raise AgentError("Stale revision")
            if row and row[2] == job.revision:
                return {"intent_id": job.intent_id, "revision": job.revision,
                        "status": "already_applied_locally"}

            timestamp = int(time.time()) if now is None else int(now)
            if job.expires_at < timestamp:
                raise AgentError("Command expired")
            exists = _peer_is_present(runner, interface.interface, interface.tool, job.public_key)
            if exists:
                _run(runner, [interface.tool, "set", interface.interface,
                              "peer", job.public_key, "remove"])
                if _peer_is_present(runner, interface.interface, interface.tool, job.public_key):
                    raise AgentError("Peer still present after removal")
            conn.execute(
                """INSERT INTO applied_removals (intent_id, server_id, public_key, revision, applied_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(intent_id) DO UPDATE SET revision=excluded.revision,
                                                     applied_at=excluded.applied_at""",
                (job.intent_id, job.server_id, job.public_key, job.revision, timestamp),
            )
            conn.commit()
            return {"intent_id": job.intent_id, "revision": job.revision,
                    "status": "removed_from_live_interface" if exists else "already_absent_from_live_interface"}
    except sqlite3.Error:
        raise AgentError("Local state persistence unavailable") from None
