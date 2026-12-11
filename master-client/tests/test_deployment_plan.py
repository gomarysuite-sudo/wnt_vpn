import unittest

from wnt_master.api import ApiError
from wnt_master.deployment_plan import (
    CATALOG, PROFILES, HostFacts, default_selection, review_plan,
)


def host(*, ram=4096, disk=16384, cpus=4, occupied=()):
    return HostFacts(ram, disk, cpus, frozenset(occupied))


class DeploymentPlanTests(unittest.TestCase):
    def assert_blocked(self, selection, **kwargs):
        result = review_plan(selection, **kwargs)
        self.assertFalse(result.valid, result)
        self.assertFalse(result.installable)
        with self.assertRaises(ApiError):
            result.require_installable()
        return result

    def test_recommended_default_is_a_valid_preview_not_install_permission(self):
        result = review_plan(default_selection())
        self.assertTrue(result.valid)
        self.assertFalse(result.installable)
        self.assertEqual(len(result.bindings), 3)
        self.assertIn("Live VPS resource and listener inventory required", result.pending)
        self.assertEqual(result.ram_budget_mib, 1280)
        self.assertEqual(result.disk_budget_mib, 5120)
        self.assertEqual(result.min_cpus, 2)
        with self.assertRaises(ApiError):
            result.require_installable()

    def test_select_all_is_blocked(self):
        result = self.assert_blocked(default_selection(CATALOG), host=host())
        self.assertTrue(any("at most three" in error for error in result.errors))
        self.assertTrue(any("443/TCP conflict" in error for error in result.errors))
        self.assertTrue(any("443/UDP conflict" in error for error in result.errors))
        self.assertTrue(any("Choose one variant" in error for error in result.errors))

    def test_tcp_udp_independent(self):
        result = review_plan(default_selection(("vless-vision-reality", "hysteria2")), host=host())
        self.assertTrue(result.valid)
        self.assertFalse(result.installable)

    def test_443_conflict_must_be_explicitly_resolved(self):
        selection = default_selection(("vless-vision-reality", "trojan-tls"))
        result = self.assert_blocked(selection)
        self.assertTrue(any("443/TCP conflict" in error for error in result.errors))
        selection[1]["port"] = 8443
        self.assertTrue(review_plan(selection).valid)
        self.assertFalse(review_plan(selection).installable)

    def test_ssh_management_port_reserved(self):
        selection = default_selection(("ssh-tcp",))
        selection[0]["port"] = 22
        result = self.assert_blocked(selection)
        self.assertTrue(any("administrative SSH" in error for error in result.errors))
        selection[0]["port"] = 2222
        self.assert_blocked(selection, ssh_port=2222)
        self.assertTrue(review_plan(selection).valid)

    def test_same_family_even_on_distinct_ports(self):
        selection = default_selection(("vless-vision-reality", "vless-xhttp-tls"))
        selection[1]["port"] = 8443
        result = self.assert_blocked(selection)
        self.assertTrue(any("Choose one variant" in error for error in result.errors))

    def test_ikev2_both_fixed_ports_reserved(self):
        selection = default_selection(("ikev2", "wireguard"))
        selection[1]["port"] = 4500
        result = self.assert_blocked(selection)
        self.assertTrue(any("4500/UDP conflict" in error for error in result.errors))
        selection[0]["port"] = 501
        self.assert_blocked(selection)
        self.assert_blocked(default_selection(("ikev2",)), host=host(occupied=(("udp", 4500),)))

    def test_shadowsocks_both_transports_reserved(self):
        result = self.assert_blocked(default_selection(("shadowsocks",)),
                                     host=host(occupied=(("udp", 8388),)))
        self.assertTrue(any("8388/UDP already occupied" in error for error in result.errors))

    def test_real_inventory_must_not_be_assumed(self):
        result = self.assert_blocked(default_selection(), host=host(
            ram=1024, disk=4096, cpus=1, occupied=(("udp", 51820),)))
        self.assertTrue(any("RAM" in error for error in result.errors))
        self.assertTrue(any("disk" in error for error in result.errors))
        self.assertTrue(any("CPU" in error for error in result.errors))
        self.assertTrue(any("already occupied" in error for error in result.errors))
        self.assert_blocked(default_selection(), host=host(occupied=(("tcp", True),)))
        self.assert_blocked(default_selection(), host={"available_ram_mib": 4096})

    def test_reject_invalid_unknown_duplicate_and_arbitrary_flags(self):
        for selection in ([], None, "wireguard", [None], [{"profile": "unknown", "port": 443}],
                          [{"profile": "wireguard", "port": True}],
                          [{"profile": "wireguard", "port": 65536}],
                          [{"profile": "wireguard", "port": 0}],
                          [{"profile": "wireguard", "port": "51820"}],
                          [{"profile": "wireguard", "port": 51820, "disable_tls": True}],
                          default_selection(("wireguard", "wireguard"))):
            with self.subTest(selection=selection):
                self.assert_blocked(selection)
        self.assert_blocked(default_selection(), ssh_port=True)

    def test_every_profile_remains_gated_even_with_generous_host_facts(self):
        for profile in PROFILES:
            with self.subTest(profile=profile.id):
                result = review_plan(default_selection((profile.id,)), host=host())
                self.assertTrue(result.valid)
                self.assertFalse(result.installable)
                with self.assertRaises(ApiError):
                    result.require_installable()


if __name__ == "__main__":
    unittest.main()
