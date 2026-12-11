import base64
import unittest
from unittest.mock import patch
from uuid import UUID

from wnt_user.api import ApiError
from wnt_user.protocol_health import ProfileIdentity
from wnt_user.wireguard_health_lab import observe, _sample

PROFILE = ProfileIdentity(str(UUID(int=1)), "wireguard", str(UUID(int=2)))
KEY = base64.b64encode(bytes(range(32))).decode("ascii")


class WireGuardHealthLabTests(unittest.TestCase):
    def test_explicit_approval_and_key_validation_precede_operations(self):
        with patch("wnt_user.wireguard_health_lab._guard") as guard:
            with self.assertRaises(ApiError):
                observe(PROFILE, KEY, network_generation="lab")
            with self.assertRaises(ApiError):
                observe(PROFILE, "invalid", network_generation="lab", confirmed=True)
            with self.assertRaises(ApiError):
                observe(PROFILE, KEY, network_generation="bad network", confirmed=True)
            guard.assert_not_called()

    def test_rtt_parser(self):
        for output, value in (("64 bytes from 198.51.100.1: time=0.15 ms", 1),
                              ("64 bytes from 198.51.100.1: time=13.42 ms", 14),
                              ("64 bytes from 198.51.100.1: time<1 ms", 1)):
            with self.subTest(output=output), patch(
                    "wnt_user.wireguard_health_lab._run", return_value=(0, output)):
                self.assertEqual(_sample(), value)
        with patch("wnt_user.wireguard_health_lab._run", return_value=(1, "")):
            self.assertIsNone(_sample())
        with patch("wnt_user.wireguard_health_lab._run", return_value=(0, "missing RTT")):
            with self.assertRaises(ApiError):
                _sample()

    def test_no_success_from_cached_handshake_or_unchanged_counters(self):
        for before, after, samples, state in (
            ((99, 100, 100), (99, 100, 100), [1, 1, 1], "probe_failed"),
            ((99, 100, 100), (99, 200, 200), [None, None, 1], "probe_failed"),
            ((1, 100, 100), (1, 200, 200), [1, 1, 1], "probe_failed"),
            ((999, 100, 100), (999, 200, 200), [1, 1, 1], "probe_failed"),
            ((99, 100, 100), (99, 200, 200), [1, 2, None], "data_path_verified"),
        ):
            with self.subTest(state=state, samples=samples), patch(
                    "wnt_user.wireguard_health_lab._guard"), patch(
                    "wnt_user.wireguard_health_lab._stats", side_effect=[before, after]), patch(
                    "wnt_user.wireguard_health_lab._sample", side_effect=samples), patch(
                    "wnt_user.wireguard_health_lab.time.time", return_value=200):
                observation, latency = observe(PROFILE, KEY, network_generation="lab", confirmed=True)
                self.assertEqual(observation.state, state)
                self.assertEqual(latency.measurement.samples_ms, tuple(samples))
