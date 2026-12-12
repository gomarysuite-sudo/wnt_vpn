import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "docker-bootstrap-lab"
spec = importlib.util.spec_from_file_location("awg_deployment", SOURCE / "amneziawg_deployment.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def fixture_elf(suffix):
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[18:20] = b"\x3e\x00"
    return bytes(header) + suffix


class BinaryDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.files = {name: fixture_elf(name.encode("ascii")) for name in lab.BINARIES}
        self.manifest = {name: (len(data), hashlib.sha256(data).hexdigest())
                         for name, data in self.files.items()}
        self.payload = b"".join(self.files.values())

    def receive(self, folder, payload, manifest):
        with patch.object(lab, "EXPECTED_BINARIES", manifest), patch.object(
                lab.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(payload))):
            lab.receive_binaries(folder)

    def test_exact_framing(self):
        with tempfile.TemporaryDirectory() as folder:
            self.receive(Path(folder), self.payload, self.manifest)
            self.assertEqual({name: (Path(folder) / name).read_bytes() for name in lab.BINARIES},
                             self.files)

    def test_reject_modified_truncated_and_trailing(self):
        for payload in (self.payload[:-1], self.payload + b"x",
                        self.payload[:40] + b"!" + self.payload[41:]):
            with self.subTest(length=len(payload)), tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(RuntimeError):
                    self.receive(Path(folder), payload, self.manifest)

    def test_wrong_architecture_even_with_matching_hash(self):
        files = dict(self.files)
        first = lab.BINARIES[0]
        files[first] = files[first][:18] + b"\xb7\x00" + files[first][20:]
        manifest = {name: (len(data), hashlib.sha256(data).hexdigest())
                    for name, data in files.items()}
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(RuntimeError):
            self.receive(Path(folder), b"".join(files.values()), manifest)

    def test_size_bound_and_fixed_names(self):
        for manifest in ({}, {**self.manifest, "../extra": (1, "0"*64)},
                         {**self.manifest, lab.BINARIES[0]: (lab.MAX_BINARY+1, "0"*64)}):
            with tempfile.TemporaryDirectory() as folder, self.assertRaises(RuntimeError):
                self.receive(Path(folder), self.payload, manifest)

    def test_build_failure_diagnostic_is_fixed_and_sanitized(self):
        for diagnostic, category in (
            ("COPY --chmod requires BuildKit; private detail", "builder-feature"),
            ("no space left on device; private detail", "storage"),
            ("private detail", "other"),
        ):
            with self.subTest(category=category), patch.object(
                    lab.subprocess, "run", return_value=SimpleNamespace(
                        returncode=1, stdout="", stderr=diagnostic)), patch.object(
                    lab, "stage") as stage:
                with self.assertRaisesRegex(RuntimeError, "^Fixed guest command failed$"):
                    lab.docker("build", ".")
                stage.assert_called_once_with("image-error-" + category)

    def test_awg_port_not_wireguard_port(self):
        self.assertTrue(lab.occupied_udp({"1111/udp": [{"HostIp": "::", "HostPort": "51821"}]}))
        self.assertFalse(lab.occupied_udp({"51820/udp": [{"HostIp": "", "HostPort": "51820"}]}))


if __name__ == "__main__":
    unittest.main()
