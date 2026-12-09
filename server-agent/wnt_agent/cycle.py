"""Opt-in, one-shot reconciliation of a signed removal against a TEST controller.

Fetch -> validate -> optionally remove live peer -> sign -> save -> upload.
There is no daemon, scheduler, public-VPS transport, or persistent-config edit.
Only HTTPS on localhost is permitted by this experimental orchestrator.
"""
import os
import stat
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import AgentError, VerifiedRemoval, apply_removal
from .pull import PullError, fetch_verified_job
from .receipt import sign_live_removal_receipt, write_new_receipt
from .state import StateError, secure_state_db
from .upload import UploadError, upload_signed_receipt


class CycleError(AgentError):
    """No secrets, command stderr, peer identifiers, or raw HTTP bodies."""


def _loopback_test_origin(origin):
    # This is deliberately stricter than the reusable mTLS client's URL policy.
    if not isinstance(origin, str):
        raise CycleError("Test controller must be HTTPS localhost")
    try:
        url = urlsplit(origin)
    except ValueError:
        raise CycleError("Invalid test controller URL") from None
    if (url.scheme != "https" or url.hostname != "localhost"
            or url.username is not None or url.password is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        raise CycleError("One-shot workflow is localhost test-only")


def _preflight_receipt_file(filename):
    if not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW"):
        raise CycleError("Protected local receipt storage requires POSIX")
    path = Path(filename)
    if not path.is_absolute():
        raise CycleError("Receipt filename must be absolute")
    try:
        folder = os.lstat(path.parent)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or folder.st_mode & 0o077):
            raise CycleError("Receipt output directory is not owner-private")
        if os.path.lexists(path):
            raise CycleError("Refusing to overwrite an existing receipt")
    except OSError:
        raise CycleError("Receipt output directory unavailable") from None
    return path


def _validate_node_signer(private_pem):
    if not isinstance(private_pem, bytes) or len(private_pem) > 8192:
        raise CycleError("Missing or invalid agent signing key")
    try:
        signer = serialization.load_pem_private_key(private_pem, password=None)
    except (TypeError, ValueError):
        raise CycleError("Missing or invalid agent signing key") from None
    if not isinstance(signer, Ed25519PrivateKey):
        raise CycleError("Agent signing key must be Ed25519")


def run_once(controller, node_id, ca_cert, client_cert, client_key,
             controller_public_pem, local_policy, state_db, *,
             execute=False, acknowledge_test_only=False,
             node_private_pem=None, receipt_output=None,
             timeout=5, now=None, runner=subprocess.run):
    """Perform at most ONE signed remove and upload a signed live observation.

    Default dry-run validates the fetched command without invoking wg or awg.
    Privileged execution requires explicit opt-in and is limited to loopback
    test-controller origins. All sensitive persistence paths are preflighted
    before any live VPN state can be modified.
    """
    _loopback_test_origin(controller)
    if type(execute) is not bool or type(acknowledge_test_only) is not bool:
        raise CycleError("Invalid execution controls")
    if execute and not acknowledge_test_only:
        raise CycleError("Explicit local test execution approval required")
    if execute:
        _validate_node_signer(node_private_pem)
        if receipt_output is None:
            raise CycleError("Protected receipt output path required")
        output = _preflight_receipt_file(receipt_output)
        try:
            secure_state_db(state_db, create=True)
        except StateError:
            raise CycleError("Unsafe local revocation ledger") from None
    elif node_private_pem is not None or receipt_output is not None:
        raise CycleError("Dry-run cannot create a signed receipt")

    try:
        fetched = fetch_verified_job(
            controller, node_id, ca_cert, client_cert, client_key,
            controller_public_pem, timeout=timeout, now=now)
    except PullError:
        raise CycleError("Signed job fetch failed authentication or validation") from None
    if fetched is None:
        return {"status": "no_signed_removal", "executed": False}

    raw, verified = fetched
    if not isinstance(verified, VerifiedRemoval) or verified.server_id != node_id:
        raise CycleError("Invalid signed command identity")
    try:
        result = apply_removal(
            verified, local_policy, state_db, execute=execute,
            runner=runner, now=now)
    except AgentError:
        raise CycleError("Live peer removal refused or failed") from None

    if not execute:
        return {
            "status": "validated_only",
            "intent_id": verified.intent_id,
            "revision": verified.revision,
            "executed": False,
        }

    # The local removal ledger has already been committed by apply_removal.
    # A failure to upload MUST preserve the receipt for deliberate retry.
    timestamp = int(time.time()) if now is None else int(now)
    try:
        signed_receipt = sign_live_removal_receipt(
            verified, result, node_private_pem, now=timestamp)
        write_new_receipt(output, signed_receipt)
    except AgentError:
        raise CycleError("Removal executed; signed receipt not safely persisted") from None

    try:
        acknowledged = upload_signed_receipt(
            controller, node_id, ca_cert, client_cert, client_key,
            output, timeout=timeout, now=now)
    except UploadError:
        raise CycleError("Removal observed; receipt saved but not acknowledged") from None
    if acknowledged["status"] != "live_removal_observed_only":
        raise CycleError("Controller did not acknowledge a live-only observation")
    return {
        "status": "live_removal_observed_only",
        "intent_id": verified.intent_id,
        "revision": verified.revision,
        "executed": True,
        "receipt_saved": True,
        "controller_ack": True,
    }
