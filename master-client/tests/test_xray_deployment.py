import hashlib
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "server-agent" / "xray-lab" / "vps_profile.py"
DEPLOY = ROOT / "master-client" / "docker-bootstrap-lab" / "xray_deployment.py"
lab = {"__name__": "xray_deployment_test"}
exec(compile(PROFILE.read_text("ascii") + "\n" + DEPLOY.read_text("ascii"),
             "<reviewed Xray guest source>", "exec"), lab)


class XrayDeploymentTests(unittest.TestCase):
    def setUp(self):
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = b"\x3e\x00"
        self.data = bytes(header) + b"fixture"

    def receive(self, path, data, expected):
        with patch.dict(lab, {"EXPECTED_CORE": expected}), patch.object(
                lab["sys"], "stdin", SimpleNamespace(buffer=io.BytesIO(data))):
            lab["receive_core"](path)

    def test_exact_delivery(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "xray"
            self.receive(path, self.data, (len(self.data), hashlib.sha256(self.data).hexdigest()))
            self.assertEqual(path.read_bytes(), self.data)

    def test_tampering_truncation_trailing_and_wrong_architecture(self):
        expected = (len(self.data), hashlib.sha256(self.data).hexdigest())
        bad_arch = self.data[:18] + b"\xb7\x00" + self.data[20:]
        for data, manifest in (
                (self.data[:-1], expected),
                (self.data + b"x", expected),
                (self.data[:-1] + b"x", expected),
                (bad_arch, (len(bad_arch), hashlib.sha256(bad_arch).hexdigest())),
                (self.data, (lab["MAX_CORE"]+1, expected[1]))):
            with self.subTest(length=len(data)), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "xray"
                with self.assertRaises(ValueError):
                    self.receive(path, data, manifest)
                self.assertFalse(path.exists())

    def test_tcp_reservations(self):
        occupied = lab["occupied_tcp"]
        self.assertTrue(occupied({"18443/tcp": [{"HostIp": "::", "HostPort": "443"}]}))
        self.assertFalse(occupied({"443/udp": [{"HostIp": "", "HostPort": "443"}]}))
        self.assertFalse(occupied({"18443/tcp": None}))
        with self.assertRaises(ValueError):
            occupied({"443/tcp": [{"HostIp": "", "HostPort": ""}]})
        with self.assertRaises(ValueError):
            occupied({"443/tcp": [{"HostIp": "", "HostPort": 443}]})


if __name__ == "__main__":
    unittest.main()
