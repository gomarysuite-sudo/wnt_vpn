"""Experimental local Windows key custody; not yet wired to peer enrollment.

Only encrypted records are written. DPAPI protects against other OS users
under its normal threat model, not malware running as the same user.
"""
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import tempfile

from .api import ApiError, identifier
from .key_adapter import EphemeralKeyPair, KeyAdapterError, _canonical_key
from .windows_acl import DirectorySecurityError, PrivateDirectory


class VaultError(Exception):
    """Sanitized key custody failure."""


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


class WindowsDPAPI:
    """Current-user DPAPI, no UI, no machine-wide protection or fallback."""
    def __init__(self):
        if os.name != "nt":
            raise VaultError("Windows DPAPI required")
        try:
            crypt = ctypes.WinDLL("crypt32.dll", use_last_error=True)
            kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
            blob = ctypes.POINTER(_Blob)
            self._protect = crypt.CryptProtectData
            self._protect.argtypes = [blob, wintypes.LPCWSTR, blob, ctypes.c_void_p,
                                      ctypes.c_void_p, wintypes.DWORD, blob]
            self._protect.restype = wintypes.BOOL
            self._unprotect = crypt.CryptUnprotectData
            self._unprotect.argtypes = [blob, ctypes.c_void_p, blob, ctypes.c_void_p,
                                        ctypes.c_void_p, wintypes.DWORD, blob]
            self._unprotect.restype = wintypes.BOOL
            self._free = kernel.LocalFree
            self._free.argtypes = [ctypes.c_void_p]
            self._free.restype = ctypes.c_void_p
        except (OSError, AttributeError):
            raise VaultError("DPAPI unavailable") from None

    def _transform(self, data, entropy, protect):
        if (not isinstance(data, bytes) or not 1 <= len(data) <= 16384
                or not isinstance(entropy, bytes) or len(entropy) != 32):
            raise VaultError("Invalid protected record")
        source = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        salt = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        input_blob = _Blob(len(data), ctypes.cast(source, ctypes.POINTER(ctypes.c_ubyte)))
        entropy_blob = _Blob(len(entropy), ctypes.cast(salt, ctypes.POINTER(ctypes.c_ubyte)))
        output = _Blob()
        try:
            fn = self._protect if protect else self._unprotect
            # CRYPTPROTECT_UI_FORBIDDEN = 1; never CRYPTPROTECT_LOCAL_MACHINE.
            if not fn(ctypes.byref(input_blob), None, ctypes.byref(entropy_blob),
                      None, None, 1, ctypes.byref(output)):
                raise VaultError("Windows key protection failed")
            if not output.pbData or not 1 <= output.cbData <= 16384:
                raise VaultError("Invalid DPAPI output")
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            ctypes.memset(source, 0, len(source))
            ctypes.memset(salt, 0, len(salt))
            if output.pbData:
                if output.cbData <= 16384:
                    ctypes.memset(output.pbData, 0, output.cbData)
                self._free(ctypes.cast(output.pbData, ctypes.c_void_p))

    def protect(self, data, entropy):
        return self._transform(data, entropy, True)

    def unprotect(self, data, entropy):
        return self._transform(data, entropy, False)


class KeyVault:
    """One immutable protected record per controller/account/device/server.

    The caller supplies an existing, private OS-user-owned directory and
    a controller identity derived from an independently trusted origin.
    Never silently replace records or regenerate on recovery failure.
    """
    def __init__(self, directory, *, backend=None):
        try:
            path = Path(directory)
            if not path.is_absolute():
                raise ValueError()
            self.directory = path.resolve(strict=True)
            if not self.directory.is_dir():
                raise ValueError()
        except (OSError, ValueError, TypeError):
            raise VaultError("Existing absolute key vault directory required") from None
        self.backend = WindowsDPAPI() if backend is None else backend
        self._directory_security = None

    @classmethod
    def open_private(cls, directory, *, create=False):
        """Use native DPAPI and a verified private directory; no mock backend."""
        try:
            security = PrivateDirectory()
            path = security.create(directory) if create is True else security.verify(directory)
            vault = cls(path)
            vault._directory_security = security
            vault._verify_directory()
            return vault
        except DirectorySecurityError:
            raise VaultError("Private vault directory verification failed") from None

    def _verify_directory(self):
        if self._directory_security is not None:
            try:
                self._directory_security.verify(self.directory)
            except DirectorySecurityError:
                raise VaultError("Private vault directory verification failed") from None

    @staticmethod
    def _binding(controller_id, account_id, device_id, server_id):
        if (not isinstance(controller_id, str)
                or re.fullmatch(r"[a-f0-9]{64}", controller_id) is None):
            raise VaultError("Invalid trusted controller identity")
        try:
            ids = [identifier(value) for value in (account_id, device_id, server_id)]
        except ApiError:
            raise VaultError("Invalid key record identity") from None
        return hashlib.sha256(
            ("WNT-WG-KEY-v1:" + ":".join([controller_id, *ids])).encode("ascii")
        ).digest()

    def has_record(self, controller_id, account_id, device_id, server_id):
        """Distinguish absence from an unreadable or suspicious existing record."""
        self._verify_directory()
        binding = self._binding(controller_id, account_id, device_id, server_id)
        target = self.directory / (binding.hex() + ".dpapi")
        try:
            info = target.lstat()
        except FileNotFoundError:
            if not self.directory.is_dir():
                raise VaultError("Key vault directory unavailable") from None
            return False
        except OSError:
            raise VaultError("Cannot inspect protected key record") from None
        if (not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & 0x400):
            raise VaultError("Unsafe protected key record")
        return True

    def store(self, pair, controller_id, account_id, device_id, server_id):
        self._verify_directory()
        binding = self._binding(controller_id, account_id, device_id, server_id)
        target = self.directory / (binding.hex() + ".dpapi")
        if not isinstance(pair, EphemeralKeyPair) or pair._private is None:
            raise VaultError("Live ephemeral key required")
        try:
            private = _canonical_key(pair._private)
            public = _canonical_key(pair.public_key.encode("ascii"))
        except (KeyAdapterError, AttributeError, UnicodeError):
            raise VaultError("Invalid key pair") from None
        # The encrypted plaintext embeds the binding as well as DPAPI entropy.
        payload = b"WNT1" + binding + private + public
        protected = self.backend.protect(payload, binding)
        if not isinstance(protected, bytes) or not 1 <= len(protected) <= 16384:
            raise VaultError("Invalid protected record")
        temporary = None
        try:
            # Write ciphertext first; publish only a complete record. Hard-link
            # creation fails rather than overwriting an existing destination.
            with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".wnt-",
                                             delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(protected)
                handle.flush()
                os.fsync(handle.fileno())
            self._verify_directory()
            os.link(temporary, target)
        except FileExistsError:
            raise VaultError("Key already exists; recover rather than replace") from None
        except OSError:
            raise VaultError("Cannot publish protected key record") from None
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass  # Only encrypted data may remain in the temp file.
        return pair.public_key

    def load(self, adapter, controller_id, account_id, device_id, server_id):
        binding = self._binding(controller_id, account_id, device_id, server_id)
        target = self.directory / (binding.hex() + ".dpapi")
        if not self.has_record(controller_id, account_id, device_id, server_id):
            raise VaultError("Protected key record unavailable")
        try:
            with target.open("rb") as handle:
                protected = handle.read(16385)
        except OSError:
            raise VaultError("Protected key record unavailable") from None
        if not 1 <= len(protected) <= 16384:
            raise VaultError("Invalid protected key record")
        payload = self.backend.unprotect(protected, binding)
        if (not isinstance(payload, bytes) or len(payload) != 124
                or payload[:4] != b"WNT1"
                or not hmac.compare_digest(payload[4:36], binding)):
            raise VaultError("Key record binding mismatch")
        try:
            private = _canonical_key(payload[36:80])
            public = _canonical_key(payload[80:124])
            pair = adapter.restore(private)
            if not hmac.compare_digest(pair.public_key.encode("ascii"), public):
                pair.discard()
                raise VaultError("Recovered public key mismatch")
        except KeyAdapterError:
            raise VaultError("Recovered key validation failed") from None
        return pair
