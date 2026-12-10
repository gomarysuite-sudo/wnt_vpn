import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

from wnt_user.key_adapter import EphemeralKeyPair
from wnt_user.key_vault import KeyVault, VaultError
from wnt_user.windows_acl import DirectorySecurityError, PrivateDirectory


@unittest.skipIf(os.name == "nt", "Windows supports native directory security")
class UnsupportedPlatformTests(unittest.TestCase):
    def test_no_portable_fallback(self):
        with self.assertRaises(DirectorySecurityError):
            PrivateDirectory()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(VaultError):
                KeyVault.open_private(Path(directory).resolve())


@unittest.skipUnless(os.name == "nt", "native Windows directory security required")
class NativeDirectoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name).resolve()
        self.path = self.parent / "private"
        self.security = PrivateDirectory()
        self.identity = (hashlib.sha256(b"https://controller.example.org").hexdigest(),
                         *(str(uuid4()) for _ in range(3)))
        self.private = base64.b64encode(bytes(range(1, 33)))
        self.public = base64.b64encode(bytes(range(33, 65)))

    def test_create_verify_and_refuse_existing(self):
        self.assertEqual(self.security.create(self.path), self.path)
        self.assertEqual(self.security.verify(self.path), self.path)
        with self.assertRaises(DirectorySecurityError):
            self.security.create(self.path)
        self.assertEqual(self.security.verify(self.path), self.path)

    def test_refuse_ordinary_directory_and_non_directory(self):
        ordinary = self.parent / "ordinary"
        ordinary.mkdir()
        with self.assertRaises(DirectorySecurityError):
            self.security.verify(ordinary)
        with self.assertRaises(VaultError):
            KeyVault.open_private(ordinary)
        file = self.parent / "file"
        file.write_text("test")
        with self.assertRaises(DirectorySecurityError):
            self.security.verify(file)
        with self.assertRaises(DirectorySecurityError):
            self.security.create(Path("relative"))

    def test_native_private_vault_roundtrip(self):
        vault = KeyVault.open_private(self.path, create=True)
        pair = EphemeralKeyPair(self.private, self.public)
        self.addCleanup(pair.discard)
        self.assertFalse(vault.has_record(*self.identity))
        vault.store(pair, *self.identity)
        self.assertTrue(vault.has_record(*self.identity))
        adapter = Mock()
        adapter.restore.side_effect = lambda value: EphemeralKeyPair(value, self.public)
        recovered = KeyVault.open_private(self.path).load(adapter, *self.identity)
        self.addCleanup(recovered.discard)
        self.assertEqual(recovered.public_key, self.public.decode("ascii"))
        adapter.restore.assert_called_once_with(self.private)

    def test_directory_replacement_detected_before_use(self):
        vault = KeyVault.open_private(self.path, create=True)
        self.path.rename(self.parent / "original")
        self.path.mkdir()
        with self.assertRaisesRegex(VaultError, "directory verification failed"):
            vault.has_record(*self.identity)
        pair = EphemeralKeyPair(self.private, self.public)
        self.addCleanup(pair.discard)
        with self.assertRaises(VaultError):
            vault.store(pair, *self.identity)
        self.assertEqual(list(self.path.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
