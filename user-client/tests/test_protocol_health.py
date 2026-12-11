import unittest
from uuid import UUID

from wnt_user.api import ApiError
from wnt_user.latency_selection import Measurement
from wnt_user.protocol_health import (
    ProfileIdentity, ProfileLatency, ProtocolObservation, review_protocols,
)

def uid(n):
    return str(UUID(int=n))

NOW = 100_000
A = ProfileIdentity(uid(1), "wireguard", uid(11))
B = ProfileIdentity(uid(2), "vless", uid(12))
C = ProfileIdentity(uid(3), "amneziawg", uid(13))


def obs(profile, state, *, generation="n1", stamp=NOW):
    return ProtocolObservation(profile, generation, stamp, state)


def latency(profile, delay):
    return ProfileLatency(profile, Measurement(profile.server_id,
        "authenticated_probe", "n1", NOW, (delay, delay, delay)))


def review(profiles, observations, measurements):
    return review_protocols(profiles, observations, measurements,
        method="authenticated_probe", network_generation="n1", now_ms=NOW)


class ProtocolHealthTests(unittest.TestCase):
    def test_slowest_verified_protocol_wins_over_faster_failed_or_reachable(self):
        result = review([A, B, C], [obs(A, "probe_failed"),
            obs(B, "data_path_verified"), obs(C, "transport_reachable")],
            [latency(A, 10), latency(B, 35), latency(C, 5)])
        self.assertEqual(result.recommendation.best, B.server_id)
        self.assertEqual(dict(result.statuses)[C], "transport_reachable")

    def test_handshake_alone_is_not_verified_data_path(self):
        result = review([A, B], [obs(A, "handshake_verified")],
                        [latency(A, 10), latency(B, 20)])
        self.assertIsNone(result.recommendation.best)
        self.assertEqual(dict(result.statuses)[B], "not_checked")

    def test_old_profile_wrong_network_stale_and_unauthorized_not_ranked(self):
        old = ProfileIdentity(A.server_id, A.protocol, uid(99))
        result = review([A, B], [obs(old, "data_path_verified"),
            obs(B, "data_path_verified", generation="n2"),
            obs(C, "data_path_verified")],
            [latency(old, 1), latency(B, 1), latency(C, 1)])
        self.assertIsNone(result.recommendation.best)
        self.assertEqual(dict(result.statuses), {A: "not_checked", B: "not_checked"})
        result = review([A], [obs(A, "data_path_verified", stamp=NOW-60_001)],
                        [latency(A, 1)])
        self.assertEqual(dict(result.statuses)[A], "stale")
        self.assertIsNone(result.recommendation.best)

    def test_old_profile_latency_not_reused_for_fresh_health(self):
        old = ProfileIdentity(A.server_id, A.protocol, uid(99))
        result = review([A], [obs(A, "data_path_verified")], [latency(old, 1)])
        self.assertIsNone(result.recommendation.best)
        self.assertEqual(result.recommendation.unmeasured, (A.server_id,))

    def test_reject_ambiguous_profiles_duplicate_observations_and_untrusted_state(self):
        old = ProfileIdentity(A.server_id, A.protocol, uid(99))
        for profiles, observations, measurements in (
            ([A, old], [], []),
            ([A], [obs(A, "data_path_verified"), obs(A, "probe_failed")], []),
            ([A], [obs(A, "connected")], []),
            ([A], [], [ProfileLatency(A, latency(B, 10).measurement)]),
            ([A], [], [latency(A, 1), latency(A, 2)]),
        ):
            with self.subTest(profiles=profiles, observations=observations):
                with self.assertRaises(ApiError):
                    review(profiles, observations, measurements)

    def test_no_icmp_based_verified_recommendation(self):
        with self.assertRaises(ApiError):
            review_protocols([A], [], [], method="icmp",
                             network_generation="n1", now_ms=NOW)


if __name__ == "__main__":
    unittest.main()
