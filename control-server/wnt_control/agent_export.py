"""Offline export of short-lived signed WireGuard peer-removal commands.

This module only reads already-authorized removal intent rows. It never signs
peer creation, cannot change desired state and does not transmit or apply jobs.
"""
import base64
import binascii
import json
import os
import stat
import time
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .db import PeerIntent


class ExportError(Exception):
    """Sanitized operator-facing failure; do not include secret bytes."""


def _canonical(obj):
    # Must match the wnt_agent.core.canonical signing contract.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _valid_uuid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _valid_public_key(value):
    if not isinstance(value, str) or not value.isascii():
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return (len(decoded) == 32 and any(decoded)
            and base64.b64encode(decoded).decode("ascii") == value)


def sign_pending_removal(db, intent_id, private_key_pem, *, timestamp=None, ttl=120):
    """Sign ONLY a current desired_action=remove row, for manual trusted transfer.

    The output is a signed command, not proof it reached or changed any VPN node.
    """
    if not _valid_uuid(intent_id):
        raise ExportError("Invalid intent identifier")
    if type(ttl) is not int or not (1 <= ttl <= 300):
        raise ExportError("Invalid command lifetime")
    if not isinstance(private_key_pem, bytes) or len(private_key_pem) > 8192:
        raise ExportError("Invalid signing key")
    try:
        signing_key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (TypeError, ValueError):
        raise ExportError("Invalid signing key") from None
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise ExportError("Ed25519 signing key required")

    with db.session() as session:
        intent = session.get(PeerIntent, intent_id)
        if not intent or intent.desired_action != "remove":
            raise ExportError("Removal intent not found or not pending")
        if not (_valid_uuid(intent.id) and _valid_uuid(intent.server_id)
                and _valid_public_key(intent.public_key)):
            raise ExportError("Invalid stored peer identity")
        if type(intent.revision) is not int or intent.revision < 1:
            raise ExportError("Invalid stored intent revision")
        payload_fields = (intent.id, intent.server_id, intent.revision, intent.public_key)

    current = int(time.time()) if timestamp is None else int(timestamp)
    intent_id, server_id, revision, public_key = payload_fields
    payload = {
        "version": 1,
        "intent_id": intent_id,
        "server_id": server_id,
        "revision": revision,
        "action": "remove",
        "public_key": public_key,
        "expires_at": current + ttl,
    }
    signature = signing_key.sign(_canonical(payload))
    signed = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    # Re-encode deterministically for manual handoff and auditability.
    return _canonical(signed) + b"\n"


def _file_guard():
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "geteuid"):
        raise ExportError("Offline signing requires a supported POSIX host")


def read_private_key(path):
    """Load an owner-only, non-symlink private signing key file."""
    _file_guard()
    path = Path(path)
    if not path.is_absolute():
        raise ExportError("Signing key path must be absolute")
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise ExportError("Unable to open protected signing key") from None
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077 or not (1 <= meta.st_size <= 8192)):
            raise ExportError("Signing key file permissions are unsafe")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(8193)
    finally:
        os.close(fd)


def write_new_job(path, contents):
    """Write an exclusive owner-only job in an owner-only directory; never overwrite."""
    _file_guard()
    path = Path(path)
    if not path.is_absolute() or path.name in ("", ".", ".."):
        raise ExportError("Job output path must be an absolute filename")
    try:
        directory = os.lstat(path.parent)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or directory.st_mode & 0o077):
            raise ExportError("Job directory permissions are unsafe")
    except OSError:
        raise ExportError("Unable to inspect job directory") from None
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise ExportError("Unable to exclusively create job file") from None
    try:
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(contents)
            handle.flush()
            os.fsync(fd)
    except OSError:
        os.close(fd)
        try:
            path.unlink()
        except OSError:
            pass
        raise ExportError("Unable to persist signed job") from None
    os.close(fd)
