import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "master-client" / "docker-bootstrap-lab"
spec = importlib.util.spec_from_file_location("multi_lab", LAB / "multi_deployment.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class MultiTests(unittest.TestCase):
    def test_composed_sources_and_nonoverlapping_networks(self):
        modules = lab.load_modules({
            "wg": (LAB / "wireguard_deployment.py").read_text("ascii"),
            "awg": (LAB / "amneziawg_deployment.py").read_text("ascii"),
            "xray": (ROOT / "server-agent" / "xray-lab" / "vps_profile.py").read_text("ascii")
                    + "\n" + (LAB / "xray_deployment.py").read_text("ascii"),
        })
        import ipaddress
        networks = [ipaddress.ip_network(modules[name][field])
                    for name, field in (("wg", "BRIDGE"), ("wg", "TUNNEL"),
                                        ("awg", "BRIDGE"), ("awg", "TUNNEL"), ("xray", "BRIDGE"))]
        self.assertFalse(any(a.overlaps(b) for i, a in enumerate(networks) for b in networks[i+1:]))
        self.assertEqual((modules["wg"]["PORT"], modules["awg"]["PORT"],
                          modules["xray"]["PUBLISH_PORT"]), (51820, 51821, 443))

    def test_payload_exact_and_corruption(self):
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = b"\x3e\x00"
        data = {name: bytes(header) + name.encode("ascii") for name in lab.NAMES}
        manifest = {name: (len(value), hashlib.sha256(value).hexdigest())
                    for name, value in data.items()}
        payload = b"".join(data.values())
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            lab.receive(folder, io.BytesIO(payload), manifest)
            self.assertEqual({name: (folder/name).read_bytes() for name in lab.NAMES}, data)
        for bad in (payload[:-1], payload + b"x", payload[:-1] + b"!"):
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                lab.receive(Path(directory), io.BytesIO(bad), manifest)

    def test_conflicts_refused_before_live_inventory(self):
        modules = {
            "wg": {"BRIDGE": "192.0.2.0/29", "TUNNEL": "198.51.100.0/30", "PORT": 51820},
            "awg": {"BRIDGE": "192.0.2.0/29", "TUNNEL": "198.51.100.4/30", "PORT": 51821},
            "xray": {"BRIDGE": "192.0.2.8/29", "PUBLISH_PORT": 443},
        }
        with self.assertRaisesRegex(RuntimeError, "subnet conflict"):
            lab.admission(modules)
        modules["awg"]["BRIDGE"] = "192.0.2.16/29"
        modules["awg"]["PORT"] = 51820
        with self.assertRaisesRegex(RuntimeError, "port conflict"):
            lab.admission(modules)

    def test_nested_lifecycle_and_failure_unwind(self):
        for fail in (False, True):
            with self.subTest(fail=fail):
                live, events = [], []
                def fake(name):
                    def deploy(*args, alongside):
                        live.append(name)
                        events.append("start-" + name)
                        def health():
                            self.assertIn(name, live)
                            if name == "xray":
                                self.assertEqual(live, ["wg", "awg", "xray"])
                                if fail:
                                    raise RuntimeError("fixture failure")
                            events.append("health-" + name)
                        try:
                            alongside(health)
                        finally:
                            self.assertEqual(live.pop(), name)
                            events.append("stop-" + name)
                    return {"deploy": deploy}
                modules = {name: fake(name) for name in ("wg", "awg", "xray")}
                with patch.object(lab, "stage"):
                    if fail:
                        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                            lab.exercise(modules, Path("."))
                    else:
                        lab.exercise(modules, Path("."))
                self.assertEqual(live, [])
                self.assertEqual([x for x in events if x.startswith("stop-")],
                                 ["stop-xray", "stop-awg", "stop-wg"])
                self.assertEqual(events[:5], ["start-wg", "start-awg", "start-xray",
                                              "health-wg", "health-awg"])


if __name__ == "__main__":
    unittest.main()
