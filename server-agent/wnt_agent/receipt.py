"""Offline signed receipt for live-interface removal, not permanent VPN revocation."""
import base64
import os
import stat
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import AgentError, VerifiedRemoval, canonical


VALID_STATUSES = frozenset({
    "removed_from_live_interface",
    "already_absent_from_live_interface",
})


def sign_live_removal_receipt(job, result, private_key_pem, *, now=None):
    """Sign result of an actual apply_removal call, never a dry run.

    A cryptographic signature authenticates the agent's claim, not the kernel
    state or durable tunnel configuration. Call only after live peer recheck.
    """
    if not isinstance(job, VerifiedRemoval) or not isinstance(result, dict):
        raise AgentError("Verified removal and result required")
    if set(result) != {"intent_id", "revision", "status"}:
        raise AgentError("Unexpected removal result")
    if (result["intent_id"] != job.intent_id
            or type(result["revision"]) is not int
            or result["revision"] != job.revision
            or result["status"] not in VALID_STATUSES):
        raise AgentError("Refusing unsigned or unsuccessful removal result")
    timestamp = int(time.time()) if now is None else int(now)
    if timestamp > job.expires_at:
        raise AgentError("Signed command has expired")
    if not isinstance(private_key_pem, bytes) or len(private_key_pem) > 8192:
        raise AgentError("Invalid agent signing key")
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (TypeError, ValueError):
        raise AgentError("Invalid agent signing key") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise AgentError("Agent signing key must be Ed25519")

    payload = {
        "version": 1,
        "kind": "live_peer_removal_receipt",
        "intent_id": job.intent_id,
        "server_id": job.server_id,
        "revision": job.revision,
        "public_key": job.public_key,
        "status": result["status"],
        "observed_at": timestamp,
        "expires_at": timestamp + 300,
    }
    signed = {
        "payload": payload,
        "signature": base64.b64encode(private_key.sign(canonical(payload))).decode("ascii"),
    }
    return canonical(signed) + b"\n"


def _supported_posix():
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "geteuid")):
        raise AgentError("Signed receipt files require a supported POSIX host")


def read_private_key(path):
    _supported_posix()
    path = Path(path)
    if not path.is_absolute():
        raise AgentError("Signing key path must be absolute")
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise AgentError("Cannot open agent signing key") from None
    try:
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o077 or not 1 <= metadata.st_size <= 8192):
            raise AgentError("Unsafe signing key permissions")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(8193)
    finally:
        os.close(fd)


def write_new_receipt(path, contents):
    """Create one owner-only receipt without following a symlink or overwriting."""
    _supported_posix()
    path = Path(path)
    if not path.is_absolute() or path.name in ("", ".", ".."):
        raise AgentError("Receipt filename must be absolute")
    try:
        folder = os.lstat(path.parent)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or folder.st_mode & 0o077):
            raise AgentError("Unsafe receipt directory permissions")
    except OSError:
        raise AgentError("Cannot inspect receipt directory") from None
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise AgentError("Receipt file already exists or cannot be created") from None
    try:
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(contents)
            handle.flush()
            os.fsync(fd)
    except OSError:
        try:
            path.unlink()
        except OSError:
            pass
        raise AgentError("Unable to persist receipt") from None
    finally:
        os.close(fd)
