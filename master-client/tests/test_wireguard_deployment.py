import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "docker-bootstrap-lab" / "wireguard_deployment.py"
spec = importlib.util.spec_from_file_location("wireguard_deployment_lab", source)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class WireGuardDeploymentTests(unittest.TestCase):
    def test_reserved_udp_ports_include_ipv4_and_ipv6(self):
        for address in ("127.0.0.1", "0.0.0.0", "::", ""):
            with self.subTest(address=address):
                self.assertTrue(lab.occupied_udp({
                    "11111/udp": [{"HostIp": address, "HostPort": "51820"}]
                }))

    def test_tcp_same_number_does_not_conflict(self):
        self.assertFalse(lab.occupied_udp({
            "51820/tcp": [{"HostIp": "0.0.0.0", "HostPort": "51820"}],
            "51820/udp": [{"HostIp": "127.0.0.1", "HostPort": "51821"}],
        }))
        self.assertFalse(lab.occupied_udp(None))
        self.assertFalse(lab.occupied_udp({"51820/udp": None}))

    def test_incomplete_binding_inventory_fails_closed(self):
        for bindings in ([], {"51820/sctp": None}, {"0/udp": None},
                         {"51820/udp": [{"HostIp": "", "HostPort": ""}]},
                         {"51820/udp": [{"HostIp": "", "HostPort": 51820}]},
                         {"51820/udp": [{}]}, {"51820/udp": "invalid"}):
            with self.subTest(bindings=bindings), self.assertRaises(ValueError):
                lab.occupied_udp(bindings)

    def test_stopped_container_blocks_before_socket_probe(self):
        row = {"HostConfig": {"PortBindings": {
            "51820/udp": [{"HostIp": "127.0.0.1", "HostPort": "51820"}]}},
            "NetworkSettings": {"Ports": {}}}
        with patch.object(lab, "ids", return_value={"a" * 64}), patch.object(
                lab, "inspect", return_value=row), patch.object(lab.socket, "socket") as sock:
            self.assertFalse(lab.port_free())
            sock.assert_not_called()

    def test_route_and_docker_subnet_overlap(self):
        for subnet in ("192.0.2.0/24", "198.51.100.1/32"):
            with patch.object(lab, "run", side_effect=[
                    '[{"dst": "' + subnet + '"}]', '[]']), patch.object(lab, "ids", return_value=set()):
                self.assertFalse(lab.subnet_clear())
        with patch.object(lab, "run", side_effect=['[{"dst":"default"}]', '[]']), patch.object(
                lab, "ids", return_value={"a" * 64}), patch.object(
                lab, "inspect", return_value={"IPAM": {"Config": [{"Subnet": "192.0.2.0/28"}]}}):
            self.assertFalse(lab.subnet_clear())
        with patch.object(lab, "run", side_effect=['[{"dst":"default"},{"dst":"10.0.2.0/24"}]', '[]']), patch.object(
                lab, "ids", return_value=set()):
            self.assertTrue(lab.subnet_clear())


if __name__ == "__main__":
    unittest.main()
