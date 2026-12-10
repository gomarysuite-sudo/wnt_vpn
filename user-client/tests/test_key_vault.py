import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from uuid import uuid4

from wnt_user.key_adapter import EphemeralKeyPair
from wnt_user.key_vault import KeyVault, VaultError, WindowsDPAPI


class BindingTests(unittest.TestCase):
    def test_requires_canonical_identity(self):
        controller = hashlib.sha256(b"https://controller.example.org").hexdigest()
        account, device, server = (str(uuid4()) for _ in range(3))
        binding = KeyVault._binding(controller, account, device, server)
        self.assertEqual(len(binding), 32)
        self.assertNotEqual(binding, KeyVault._binding(controller, account, server, device))
        with self.assertRaises(VaultError):
            KeyVault._binding(controller, account, "../bad", server)
        with self.assertRaises(VaultError):
            KeyVault._binding("invalid", account, device, server)

    @unittest.skipIf(os.name == "nt", "Windows supports DPAPI")
    def test_no_insecure_non_windows_fallback(self):
        with self.assertRaises(VaultError):
            WindowsDPAPI()


@unittest.skipUnless(os.name == "nt", "native Windows DPAPI required")
class NativeVaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.vault = KeyVault(self.directory)
        self.identity = (hashlib.sha256(b"https://controller.example.org").hexdigest(),
                         *(str(uuid4()) for _ in range(3)))
        self.private = base64.b64encode(bytes(range(1, 33)))
        self.public = base64.b64encode(bytes(range(33, 65)))
        self.pair = EphemeralKeyPair(self.private, self.public)
        self.addCleanup(self.pair.discard)
        self.adapter = Mock()
        self.adapter.restore.side_effect = lambda value: EphemeralKeyPair(value, self.public)

    def test_native_roundtrip_and_no_overwrite(self):
        self.assertEqual(self.vault.store(self.pair, *self.identity), self.public.decode())
        paths = list(self.directory.iterdir())
        self.assertEqual(len(paths), 1)
        encrypted = paths[0].read_bytes()
        self.assertNotIn(self.private, encrypted)
        self.assertNotIn(self.public, encrypted)
        recovered = KeyVault(self.directory).load(self.adapter, *self.identity)
        self.addCleanup(recovered.discard)
        self.assertEqual(recovered.public_key, self.public.decode())
        self.adapter.restore.assert_called_once_with(self.private)
        with self.assertRaisesRegex(VaultError, "already exists"):
            self.vault.store(self.pair, *self.identity)
        self.assertEqual(paths[0].read_bytes(), encrypted)
        self.assertEqual(list(self.directory.iterdir()), paths)

    def test_wrong_binding_and_corruption_fail_closed(self):
        self.vault.store(self.pair, *self.identity)
        original = next(self.directory.iterdir())
        changed = (*self.identity[:3], str(uuid4()))
        alternate = self.directory / (KeyVault._binding(*changed).hex() + ".dpapi")
        alternate.write_bytes(original.read_bytes())
        with self.assertRaises(VaultError):
            self.vault.load(self.adapter, *changed)
        original.write_bytes(b"corrupt")
        with self.assertRaises(VaultError):
            self.vault.load(self.adapter, *self.identity)
        self.adapter.restore.assert_not_called()

    def test_wrong_derived_public_key_rejected(self):
        self.vault.store(self.pair, *self.identity)
        wrong = EphemeralKeyPair(self.private, base64.b64encode(bytes(range(65, 97))))
        self.adapter.restore.side_effect = None
        self.adapter.restore.return_value = wrong
        with self.assertRaisesRegex(VaultError, "public key mismatch"):
            self.vault.load(self.adapter, *self.identity)
        self.assertIsNone(wrong._private)


if __name__ == "__main__":
    unittest.main()
