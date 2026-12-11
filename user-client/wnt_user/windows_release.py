"""Download and verify one pinned upstream Windows MSI for disposable CI.

No installation, extraction, service control or execution. The release key
and format are documented by WireGuard for Windows v1.1.1, updater/constants.go
and updater/signify.go. The current signed list may remove this version;
that is a deliberate failure, not permission to select another version.
"""
import argparse
import base64
import hashlib
import hmac
from pathlib import Path
import re
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RELEASE_KEY = "RWRNqGKtBXftKTKPpBPGDMe8jHLnFQ0EdRy8Wg0apV6vTDFLAODD83G4"
BASE = "https://download.wireguard.com/windows-client/"
MSI_NAME = "wireguard-amd64-1.1.1.msi"
LIST_LIMIT = 512 * 1024
MSI_LIMIT = 100 * 1024 * 1024


class ReleaseError(Exception):
    """Sanitized upstream verification failure."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReleaseError("Unexpected upstream redirect")


def _fetch(name, limit):
    if name not in ("latest.sig", MSI_NAME):
        raise ReleaseError("Unapproved upstream resource")
    try:
        # Fixed HTTPS origin, standard TLS verification, no redirects/proxy.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(BASE + name, timeout=30) as response:
            if response.status != 200:
                raise ReleaseError("Unexpected upstream response")
            data = response.read(limit + 1)
    except (OSError, ValueError):
        raise ReleaseError("Upstream download failed") from None
    if not 0 < len(data) <= limit:
        raise ReleaseError("Invalid upstream download size")
    return data


def verify_manifest(raw, release_key=RELEASE_KEY):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= LIST_LIMIT:
        raise ReleaseError("Invalid signed release list")
    try:
        key = base64.b64decode(release_key, validate=True)
        comment, encoded, body = raw.split(b"\n", 2)
        signature = base64.b64decode(encoded, validate=True)
        if (len(key) != 42 or key[:2] != b"Ed" or len(signature) != 74
                or not comment.startswith(b"untrusted comment: ")
                or not hmac.compare_digest(signature[:10], key[:10])):
            raise ValueError()
        Ed25519PublicKey.from_public_bytes(key[10:]).verify(signature[10:], body)
    except (ValueError, TypeError, InvalidSignature):
        raise ReleaseError("Invalid upstream release signature") from None

    entries = {}
    for line in body.split(b"\n"):
        if not line and line == body.split(b"\n")[-1]:
            # Only the trailing newline is optional; empty interior lines
            # are rejected below by comparing the reconstructed body.
            continue
        match = re.fullmatch(
            rb"([0-9a-f]{64})  (wireguard-(?:amd64|arm64|x86)-[0-9]+(?:\.[0-9]+){1,3}\.msi)",
            line)
        if match is None:
            raise ReleaseError("Unexpected signed release entry")
        name = match[2].decode("ascii")
        if name in entries:
            raise ReleaseError("Duplicate signed release entry")
        entries[name] = bytes.fromhex(match[1].decode("ascii"))
    if not entries or b"\n\n" in body or body.startswith(b"\n"):
        raise ReleaseError("Invalid signed release entries")
    if MSI_NAME not in entries:
        raise ReleaseError("Pinned MSI absent from current signed list; review version")
    return entries[MSI_NAME]


def verify_msi(data, expected):
    if (not isinstance(data, bytes) or not 8 <= len(data) <= MSI_LIMIT
            or not data.startswith(bytes.fromhex("d0cf11e0a1b11ae1"))
            or not isinstance(expected, bytes) or len(expected) != 32
            or not hmac.compare_digest(hashlib.blake2b(data, digest_size=32).digest(), expected)):
        raise ReleaseError("Pinned MSI digest or format mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path,
                        help="Existing disposable private CI directory")
    args = parser.parse_args()
    directory = args.output_dir.resolve(strict=True)
    if not directory.is_dir():
        raise ReleaseError("Existing output directory required")
    target = directory / MSI_NAME
    if target.exists():
        raise ReleaseError("Refusing to overwrite an existing MSI")
    digest = verify_manifest(_fetch("latest.sig", LIST_LIMIT))
    data = _fetch(MSI_NAME, MSI_LIMIT)
    verify_msi(data, digest)
    with target.open("xb") as handle:
        handle.write(data)
    print("Signed upstream release and BLAKE2b-256 verified:", MSI_NAME)
    print("SHA256:", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    try:
        main()
    except (ReleaseError, OSError):
        raise SystemExit("Upstream Windows package verification failed; review source and pin") from None
