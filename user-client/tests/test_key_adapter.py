import base64
import hashlib
import os
from pathlib import Path
import pickle
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from wnt_user.key_adapter import KeyAdapterError, WireGuardKeyAdapter


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tool = Path(self.temp.name).resolve() / ("wg.exe" if os.name == "nt" else "wg")
        self.tool.write_bytes(b"disposable mocked executable")
        self.digest = hashlib.sha256(self.tool.read_bytes()).hexdigest()
        self.adapter = WireGuardKeyAdapter(self.tool, self.digest)
        self.private = base64.b64encode(bytes(range(1, 33)))
        self.public = base64.b64encode(bytes(range(33, 65)))

    def test_only_fixed_operations_and_stdin(self):
        with patch("wnt_user.key_adapter.subprocess.run", side_effect=[
            subprocess.CompletedProcess([], 0, stdout=self.private + b"\n"),
            subprocess.CompletedProcess([], 0, stdout=self.public + b"\r\n"),
        ]) as run:
            pair = self.adapter.generate()
            self.assertEqual(pair.public_key, self.public.decode("ascii"))
            first, second = run.call_args_list
            self.assertEqual(first.args[0], [str(self.tool), "genkey"])
            self.assertEqual(second.args[0], [str(self.tool), "pubkey"])
            self.assertEqual(first.kwargs["input"], b"")
            self.assertEqual(second.kwargs["input"], self.private + b"\n")
            for call in (first, second):
                self.assertIs(call.kwargs["shell"], False)
                self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertNotIn(self.private.decode(), repr(pair))
            with self.assertRaises(TypeError):
                pickle.dumps(pair)
            pair.discard()
            self.assertIsNone(pair._private)

    def test_changed_binary_not_executed(self):
        self.tool.write_bytes(b"changed")
        with patch("wnt_user.key_adapter.subprocess.run") as run:
            with self.assertRaisesRegex(KeyAdapterError, "digest mismatch"):
                self.adapter.generate()
            run.assert_not_called()

    def test_wrong_digest_and_relative_path_rejected(self):
        with self.assertRaises(KeyAdapterError):
            WireGuardKeyAdapter(self.tool, "0" * 64)
        with self.assertRaises(KeyAdapterError):
            WireGuardKeyAdapter("wg", self.digest)

    def test_malformed_output_and_process_failure(self):
        for result in (
            subprocess.CompletedProcess([], 1, stdout=self.private),
            subprocess.CompletedProcess([], 0, stdout=b"arbitrary text"),
            subprocess.CompletedProcess([], 0, stdout=base64.b64encode(bytes(32))),
            subprocess.CompletedProcess([], 0, stdout=self.private + b"extra"),
            subprocess.TimeoutExpired("wg", 5),
        ):
            with self.subTest(result=type(result)):
                with patch("wnt_user.key_adapter.subprocess.run",
                           side_effect=[result]):
                    with self.assertRaises(KeyAdapterError):
                        self.adapter.generate()


@unittest.skipUnless(os.getenv("WNT_REAL_WG_TEST") == "1", "requires installed lab wg utility")
class RealWireGuardTest(unittest.TestCase):
    def test_generate_and_independently_derive(self):
        # CI obtains the executable from its Ubuntu package manager. The hash
        # records that installed binary; this is not a production trust pin.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        path = Path("/usr/bin/wg")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        adapter = WireGuardKeyAdapter(path, digest)
        pair, second = adapter.generate(), adapter.generate()
        try:
            self.assertNotEqual(pair.public_key, second.public_key)
            public = X25519PrivateKey.from_private_bytes(
                base64.b64decode(pair._private)).public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.assertEqual(pair.public_key, base64.b64encode(public).decode("ascii"))
        finally:
            pair.discard()
            second.discard()


if __name__ == "__main__":
    unittest.main()
