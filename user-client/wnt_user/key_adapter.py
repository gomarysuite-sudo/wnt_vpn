"""Lab-only key generation via the upstream wg utility, without tunnel operations.

Private material is process-local and never registered or persisted here.
Python bytes cannot guarantee secure memory erasure.
"""
import base64
import binascii
import hashlib
import hmac
from pathlib import Path
import re
import subprocess


class KeyAdapterError(Exception):
    """Sanitized local utility failure."""


def _canonical_key(output):
    if not isinstance(output, bytes) or len(output) > 46:
        raise KeyAdapterError("Invalid key utility output")
    value = output.rstrip(b"\r\n")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise KeyAdapterError("Invalid key utility output") from None
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw) != value:
        raise KeyAdapterError("Invalid key utility output")
    return value


class EphemeralKeyPair:
    __slots__ = ("_private", "public_key")

    def __init__(self, private_key, public_key):
        self._private = private_key
        self.public_key = public_key.decode("ascii")

    def __repr__(self):
        return "<EphemeralKeyPair: private material redacted>"

    def __reduce__(self):
        raise TypeError("Key material cannot be serialized")

    def discard(self):
        # Drop our reference; this is not guaranteed secure memory erasure.
        self._private = None


class WireGuardKeyAdapter:
    """Only wg genkey/pubkey; no interface, shell, or automatic discovery.

    The caller must supply a trusted, operator-approved executable and its
    independently verified SHA-256. The executable and parent directory
    must be protected against replacement. A digest check alone does not
    establish provenance or eliminate a filesystem race.
    """

    def __init__(self, executable, expected_sha256):
        try:
            path = Path(executable)
            if (not path.is_absolute() or path.name.lower() not in ("wg", "wg.exe")
                    or not isinstance(expected_sha256, str)
                    or re.fullmatch(r"[a-f0-9]{64}", expected_sha256) is None):
                raise ValueError()
            self._path = path.resolve(strict=True)
            if self._path.name.lower() not in ("wg", "wg.exe") or not self._path.is_file():
                raise ValueError()
        except (OSError, ValueError, TypeError):
            raise KeyAdapterError("Approved absolute wg executable required") from None
        self._digest = expected_sha256
        self._verify()

    def _verify(self):
        try:
            with self._path.open("rb") as binary:
                actual = hashlib.file_digest(binary, "sha256").hexdigest()
        except OSError:
            raise KeyAdapterError("Cannot verify key utility") from None
        if not hmac.compare_digest(actual, self._digest):
            raise KeyAdapterError("Key utility digest mismatch")

    def _call(self, command, input_bytes=None):
        self._verify()
        try:
            result = subprocess.run(
                [str(self._path), command],
                input=b"" if input_bytes is None else input_bytes,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                shell=False, timeout=5, check=False,
                cwd=str(self._path.parent))
        except (OSError, subprocess.SubprocessError):
            raise KeyAdapterError("Key utility failed") from None
        if result.returncode != 0:
            raise KeyAdapterError("Key utility failed")
        return _canonical_key(result.stdout)

    def restore(self, private_key):
        """Re-derive public material locally for a recovered key."""
        private = _canonical_key(private_key)
        public = self._call("pubkey", private + b"\n")
        if hmac.compare_digest(private, public):
            raise KeyAdapterError("Invalid derived public key")
        return EphemeralKeyPair(private, public)

    def generate(self):
        return self.restore(self._call("genkey"))
