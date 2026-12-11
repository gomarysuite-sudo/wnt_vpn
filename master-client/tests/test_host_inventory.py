import os
import socket
import subprocess
import unittest

from wnt_master.api import ApiError
from wnt_master.deployment_plan import default_selection, review_plan
from wnt_master.host_inventory import INVENTORY_PROBE, parse_inventory

HEADER = (b"kernel=Linux\narch=x86_64\nuid=0\nos=ubuntu\nversion=\"24.04\"\n"
          b"privileged=yes\ndocker=yes\napt=yes\n")
SAMPLE = HEADER + (
    b"inventory=1\nram_mib=4096\ncpu_count=4\nroot_disk_mib=12000\n"
    b"socket=tcp/22\nsocket=udp/51820\nsocket=tcp/443\n"
    b'binding={"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"8443"}]}\n'
    b'published={"443/tcp":[{"HostIp":"::","HostPort":"8443"}]}\n'
    b"docker_disk_mib=8000\ncontainers=1\ndaemon=local\ninventory_end=1\n"
)


class InventoryTests(unittest.TestCase):
    def test_inventory_accounts_for_host_and_docker(self):
        inv = parse_inventory(SAMPLE)
        self.assertEqual(inv.container_count, 1)
        self.assertEqual(inv.facts.available_disk_mib, 8000)
        self.assertEqual(inv.facts.available_ram_mib, 4096)
        self.assertEqual(inv.facts.cpu_count, 4)
        self.assertEqual(inv.facts.occupied, frozenset({
            ("tcp", 22), ("udp", 51820), ("tcp", 443), ("tcp", 8443)}))
        review = review_plan(default_selection(), host=inv.facts)
        self.assertFalse(review.valid)
        self.assertTrue(any("443/TCP" in error for error in review.errors))
        self.assertTrue(any("51820/UDP" in error for error in review.errors))
        self.assertFalse(review.installable)

    def test_stopped_container_reserved_port_is_counted(self):
        inv = parse_inventory(SAMPLE.replace(
            b'published={"443/tcp":[{"HostIp":"::","HostPort":"8443"}]}',
            b"published=null"))
        self.assertIn(("tcp", 8443), inv.facts.occupied)

    def test_no_docker_is_not_install_approval(self):
        inv = parse_inventory(HEADER.replace(b"docker=yes", b"docker=no") + (
            b"inventory=1\nram_mib=4096\ncpu_count=4\nroot_disk_mib=12000\n"
            b"socket=tcp/22\ndocker_disk_mib=8000\ncontainers=0\ndaemon=absent\ninventory_end=1\n"))
        self.assertEqual(inv.docker_daemon, "absent")
        result = review_plan(default_selection(), host=inv.facts)
        self.assertTrue(result.valid)
        self.assertFalse(result.installable)

    def test_fail_closed(self):
        for blob in (
            SAMPLE[:-16],
            SAMPLE + b"unexpected=1\n",
            SAMPLE.replace(b"containers=1", b"containers=2"),
            SAMPLE.replace(b"cpu_count=4", b"cpu_count=0"),
            SAMPLE.replace(b"ram_mib=4096", b"ram_mib=-1"),
            SAMPLE.replace(b"socket=tcp/22", b"socket=tcp/0"),
            SAMPLE.replace(b"socket=tcp/22", b"socket=sctp/22"),
            SAMPLE.replace(b'"HostPort":"8443"', b'"HostPort":""'),
            SAMPLE.replace(b'"443/tcp"', b'"443/sctp"'),
            SAMPLE.replace(b'"HostIp":"::"', b'"HostIp":"::","HostIp":"0.0.0.0"'),
            SAMPLE.replace(b"daemon=local", b"daemon=absent"),
            SAMPLE.replace(b"privileged=yes", b"privileged=no"),
            SAMPLE.replace(b"ram_mib=4096", b"ram_mib=4096\nram_mib=1"),
            b"x" * 65537,
        ):
            with self.subTest(blob=blob[:160]):
                with self.assertRaises(ApiError):
                    parse_inventory(blob)


@unittest.skipUnless(os.environ.get("WNT_HOST_INVENTORY_LAB") == "1"
                     and os.environ.get("GITHUB_ACTIONS") == "true"
                     and os.environ.get("RUNNER_OS") == "Linux",
                     "explicit disposable Linux CI only")
class LinuxProbeTests(unittest.TestCase):
    def test_actual_fixed_command_observes_bound_sockets(self):
        # No privileged mutations or external connections; temporary
        # loopback sockets prove the real Linux inventory command works.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen(1)
            udp.bind(("127.0.0.1", 0))
            result = subprocess.run(["/bin/sh", "-c", INVENTORY_PROBE],
                                    capture_output=True, timeout=35, check=False)
            self.assertEqual(result.returncode, 0, "Fixed inventory command failed")
            inv = parse_inventory(result.stdout)
            self.assertIn(("tcp", tcp.getsockname()[1]), inv.facts.occupied)
            self.assertIn(("udp", udp.getsockname()[1]), inv.facts.occupied)
            self.assertGreater(inv.facts.cpu_count, 0)
            self.assertGreater(inv.facts.available_ram_mib, 0)
            self.assertGreater(inv.facts.available_disk_mib, 0)


if __name__ == "__main__":
    unittest.main()
