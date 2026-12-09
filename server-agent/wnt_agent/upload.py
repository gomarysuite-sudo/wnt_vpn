"""Manual outbound mTLS submission of one already-signed live peer receipt.

No VPN execution, no polling daemon, no unsigned status updates. The control
server independently verifies the pinned Ed25519 node key and intent revision.
"""
import os
import ssl
import stat
import time
from urllib import error, request

from .core import AgentError, canonical_base64, load_json
from .pull import PullError, _NoRedirect, _endpoint_url, _safe_file, _tls_context


class UploadError(AgentError):
    """Sanitized transport/receipt failure without URL, keys or receipt contents."""


RECEIPT_FIELDS = frozenset({
    "version", "kind", "intent_id", "server_id", "revision",
    "public_key", "status", "observed_at", "expires_at",
})
RECEIPT_STATUSES = frozenset({
    "removed_from_live_interface", "already_absent_from_live_interface",
})
MAX_RECEIPT_BYTES = 16384
MAX_ACK_BYTES = 2048


def read_signed_receipt(path, node_id, *, now=None):
    """Only read a small, owner-only file and verify fixed receipt structure.

    The remote controller performs Ed25519 signature verification. This local
    check prevents an accidentally selected arbitrary file leaving the node.
    """
    try:
        protected = _safe_file(path, private=True)
        fd = os.open(protected, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or meta.st_mode & 0o077 or meta.st_size > MAX_RECEIPT_BYTES):
                raise UploadError("Unsafe signed receipt file")
            raw = os.read(fd, MAX_RECEIPT_BYTES + 1)
        finally:
            os.close(fd)
    except PullError:
        raise UploadError("Receipt file is not securely provisioned") from None
    except OSError:
        raise UploadError("Unable to read protected receipt") from None

    if not raw or len(raw) > MAX_RECEIPT_BYTES:
        raise UploadError("Invalid signed receipt size")
    try:
        document = load_json(raw)
        if not isinstance(document, dict) or set(document) != {"payload", "signature"}:
            raise UploadError("Unexpected receipt envelope")
        p = document["payload"]
        if not isinstance(p, dict) or set(p) != RECEIPT_FIELDS:
            raise UploadError("Unexpected receipt payload")
        canonical_base64(document["signature"], 64)
        canonical_base64(p["public_key"], 32)
        if (type(p["version"]) is not int or p["version"] != 1
                or p["kind"] != "live_peer_removal_receipt"
                or p["server_id"] != node_id
                or type(p["revision"]) is not int or p["revision"] <= 0
                or p["status"] not in RECEIPT_STATUSES
                or type(p["observed_at"]) is not int
                or type(p["expires_at"]) is not int):
            raise UploadError("Receipt does not match expected VPS")
        now_sec = int(time.time()) if now is None else int(now)
        if not p["observed_at"] - 30 <= now_sec <= p["expires_at"]:
            raise UploadError("Receipt expired or from the future")
        if p["expires_at"] != p["observed_at"] + 300:
            raise UploadError("Unexpected receipt lifetime")
    except (AgentError, TypeError, ValueError, KeyError):
        raise UploadError("Malformed signed receipt") from None
    return raw, p


def upload_signed_receipt(base_url, node_id, ca_cert, client_cert, client_key,
                          receipt_path, *, timeout=5, now=None):
    """Send an existing receipt with mTLS, requiring a matching bounded ACK."""
    if type(timeout) not in (int, float) or not 1 <= timeout <= 20:
        raise UploadError("Invalid network deadline")
    try:
        base = _endpoint_url(base_url, node_id)
        tls = _tls_context(ca_cert, client_cert, client_key)
    except PullError:
        raise UploadError("Invalid authenticated controller configuration") from None
    raw, receipt = read_signed_receipt(receipt_path, node_id, now=now)
    url = base[:-len("/next")] + "/receipts"
    opener = request.build_opener(
        request.ProxyHandler({}),
        request.HTTPSHandler(context=tls),
        _NoRedirect(),
    )
    req = request.Request(
        url, data=raw, method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "User-Agent": "WNT-Agent-Development/1"},
    )
    try:
        with opener.open(req, timeout=timeout) as response:
            if response.status != 201:
                raise UploadError("Unexpected receipt acknowledgment")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise UploadError("Compressed receipt acknowledgment forbidden")
            if response.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                raise UploadError("Invalid receipt acknowledgment type")
            answer = response.read(MAX_ACK_BYTES + 1)
            if not answer or len(answer) > MAX_ACK_BYTES:
                raise UploadError("Invalid receipt acknowledgment length")
    except (error.HTTPError, error.URLError, OSError, ssl.SSLError, TimeoutError, PullError):
        raise UploadError("Authenticated receipt delivery rejected or unavailable") from None

    try:
        ack = load_json(answer, max_bytes=MAX_ACK_BYTES)
        if (not isinstance(ack, dict) or set(ack) !=
                {"status", "intent_id", "server_id", "revision", "result_status"}
                or ack["status"] != "live_removal_observed_only"
                or ack["intent_id"] != receipt["intent_id"]
                or ack["server_id"] != node_id
                or type(ack["revision"]) is not int
                or ack["revision"] != receipt["revision"]
                or ack["result_status"] != receipt["status"]):
            raise UploadError("Mismatched receipt acknowledgment")
    except (AgentError, TypeError, ValueError, KeyError):
        raise UploadError("Untrusted receipt acknowledgment") from None
    return ack
