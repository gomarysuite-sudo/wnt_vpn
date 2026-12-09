"""Outbound, fail-closed mTLS pull of already-signed removal jobs.

A transport prototype only: no server endpoint or automatic privileged apply.
The independent Ed25519 job signature is ALWAYS verified after TLS.
"""
import os
import ssl
import stat
from pathlib import Path
from urllib import error, parse, request
from uuid import UUID

from .core import AgentError, MAX_JSON_BYTES, verify_job
from .receipt import write_new_receipt


class PullError(AgentError):
    """Sanitized transport/validation errors. Never expose TLS keys or responses."""


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PullError("Unexpected HTTP redirect")


def _safe_file(filename, *, private):
    """Only operator-owned regular files within an operator-private directory."""
    if not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW"):
        raise PullError("POSIX protected certificate storage required")
    name = Path(filename)
    if not name.is_absolute():
        raise PullError("TLS material requires an absolute pathname")
    try:
        folder = os.lstat(name.parent)
        item = os.lstat(name)
        if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
                or folder.st_mode & 0o077):
            raise PullError("Unsafe TLS material directory")
        if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                or item.st_mode & 0o022 or (private and item.st_mode & 0o077)):
            raise PullError("Unsafe TLS material file")
    except OSError:
        raise PullError("TLS material unavailable") from None
    return str(name)


def _endpoint_url(base, node_id):
    try:
        if not isinstance(node_id, str) or str(UUID(node_id)) != node_id:
            raise ValueError()
    except (ValueError, AttributeError):
        raise PullError("Invalid expected VPS identity") from None
    if not isinstance(base, str) or len(base) > 512:
        raise PullError("Invalid HTTPS endpoint")
    try:
        parsed = parse.urlsplit(base)
        port = parsed.port
        hostname = parsed.hostname
    except ValueError:
        raise PullError("Invalid HTTPS endpoint") from None
    if (parsed.scheme != "https" or not hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in ("", "/") or "%" in parsed.netloc
            or (port is not None and not 1 <= port <= 65535)):
        raise PullError("Refusing non-private or non-HTTPS dispatch URL")
    return base.rstrip("/") + "/v1/agent/" + node_id + "/next"


def _tls_context(cafile, certfile, keyfile):
    ca = _safe_file(cafile, private=False)
    cert = _safe_file(certfile, private=False)
    key = _safe_file(keyfile, private=True)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.options |= ssl.OP_NO_COMPRESSION
        # The isolated, pre-enrolled CA is the ONLY certificate trust root.
        ctx.load_verify_locations(cafile=ca)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    except (OSError, ssl.SSLError, ValueError):
        raise PullError("Cannot initialize pinned mutual TLS credentials") from None
    return ctx


def fetch_verified_job(base_url, node_id, ca_cert, client_cert, client_key,
                       controller_public_pem, *, timeout=5, now=None):
    """Return (signed_bytes, VerifiedRemoval) or None if HTTPS 204.

    This NEVER executes a VPN operation. An eventual dispatcher must authorize
    the client certificate for THIS node UUID and only serve pending removals.
    """
    if type(timeout) not in (int, float) or not 1 <= timeout <= 20:
        raise PullError("Invalid network deadline")
    url = _endpoint_url(base_url, node_id)
    context = _tls_context(ca_cert, client_cert, client_key)
    opener = request.build_opener(
        request.ProxyHandler({}),  # Never leak node identity via ambient proxies.
        request.HTTPSHandler(context=context),
        _NoRedirect(),
    )
    req = request.Request(
        url, method="GET",
        headers={"Accept": "application/json", "User-Agent": "WNT-Agent-Development/1"},
    )
    try:
        with opener.open(req, timeout=timeout) as response:
            status = response.status
            if status == 204:
                return None
            if status != 200:
                raise PullError("Unexpected dispatch response status")
            encoding = response.headers.get("Content-Encoding", "identity").lower()
            if encoding != "identity":
                raise PullError("Compressed dispatch response forbidden")
            media_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if media_type != "application/json":
                raise PullError("Dispatch response must be JSON")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                if not content_length.isascii() or not content_length.isdigit():
                    raise PullError("Invalid dispatch response length")
                if int(content_length) > MAX_JSON_BYTES:
                    raise PullError("Oversized signed job")
            raw = response.read(MAX_JSON_BYTES + 1)
            if len(raw) > MAX_JSON_BYTES:
                raise PullError("Oversized signed job")
            if content_length is not None and len(raw) != int(content_length):
                raise PullError("Truncated signed job")
    except PullError:
        raise
    except (error.HTTPError, error.URLError, OSError, ssl.SSLError, TimeoutError):
        raise PullError("Authenticated HTTPS dispatch unavailable") from None

    try:
        verified = verify_job(raw, controller_public_pem, now=now)
    except AgentError:
        raise PullError("Untrusted or invalid signed job") from None
    if verified.server_id != node_id:
        raise PullError("Signed job addressed to another VPS")
    return raw, verified


def read_pinned_controller_key(path):
    """Read trusted Ed25519 public PEM only from a protected local file."""
    pathname = _safe_file(path, private=False)
    try:
        fd = os.open(pathname, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_size > 4096:
                raise PullError("Controller trust file too large")
            data = os.read(fd, 4097)
        finally:
            os.close(fd)
    except OSError:
        raise PullError("Controller trust key unavailable") from None
    if not data or len(data) > 4096:
        raise PullError("Invalid controller trust key size")
    return data


def write_fetched_job(output, result):
    """Store verified signed bytes for deliberate *separate* local apply."""
    if result is None:
        return False
    if (not isinstance(result, tuple) or len(result) != 2):
        raise PullError("Invalid verified job")
    raw, verified = result
    # Guarantee only verified, typed remove jobs enter the output writer.
    from .core import VerifiedRemoval
    if not isinstance(verified, VerifiedRemoval) or not isinstance(raw, bytes):
        raise PullError("Unverified job result")
    try:
        write_new_receipt(output, raw)  # Owner-only, no-overwrite file writer.
    except AgentError:
        raise PullError("Cannot safely save signed job") from None
    return True
