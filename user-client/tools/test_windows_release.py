import base64
import hashlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wnt_user.windows_release import MSI_NAME, ReleaseError, verify_manifest, verify_msi


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.header = b"Ed12345678"
        self.key = base64.b64encode(self.header + self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        self.msi = bytes.fromhex("d0cf11e0a1b11ae1") + b"disposable fixture"
        self.digest = hashlib.blake2b(self.msi, digest_size=32).digest()
        self.line = (self.digest.hex() + "  " + MSI_NAME + "\n").encode()

    def signed(self, body):
        return (b"untrusted comment: test only\n" + base64.b64encode(
            self.header + self.signer.sign(body)) + b"\n" + body)

    def test_valid(self):
        expected = verify_manifest(self.signed(self.line), self.key)
        self.assertEqual(expected, self.digest)
        verify_msi(self.msi, expected)

    def test_tampering(self):
        raw = self.signed(self.line)
        with self.assertRaises(ReleaseError):
            verify_manifest(raw[:-1] + b"X", self.key)
        with self.assertRaises(ReleaseError):
            verify_msi(self.msi + b"X", self.digest)

    def test_refuse_duplicate_missing_unexpected_entries(self):
        for body in (self.line + self.line, self.line.replace(b"1.1.1", b"2.0.0"),
                     self.line + b"\n", self.line.replace(b"wireguard-", b"../wireguard-")):
            with self.subTest(body=body):
                with self.assertRaises(ReleaseError):
                    verify_manifest(self.signed(body), self.key)

    def test_format_gate(self):
        wrong = b"not an MSI"
        with self.assertRaises(ReleaseError):
            verify_msi(wrong, hashlib.blake2b(wrong, digest_size=32).digest())


if __name__ == "__main__":
    unittest.main()
