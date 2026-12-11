import unittest
from uuid import UUID

from wnt_user.api import ApiError
from wnt_user.latency_selection import Measurement, recommend

A, B, C, D = (str(UUID(int=n)) for n in range(1, 5))
NOW = 100_000


def sample(node, values, *, method="tcp_connect", network="n1", stamp=NOW):
    return Measurement(node, method, network, stamp, values)


def review(eligible, rows):
    return recommend(eligible, rows, method="tcp_connect",
                     network_generation="n1", now_ms=NOW)


class LatencyPolicyTests(unittest.TestCase):
    def test_select_lowest_median_among_equally_reliable_nodes(self):
        result = review([A, B, C], [sample(A, (20, 200, 21)),
                                   sample(B, (30, 30, 30)),
                                   sample(C, (1, 1, None))])
        self.assertEqual(result.best, A)
        self.assertEqual([x.server_id for x in result.ranked], [A, B, C])
        self.assertEqual(result.ranked[0].median_ms, 21)

    def test_stale_wrong_network_method_and_unauthorized_not_ranked(self):
        result = review([A, B, C], [sample(A, (1, 1, 1), stamp=NOW-60_001),
                                   sample(B, (1, 1, 1), network="n2"),
                                   sample(C, (1, 1, 1), method="icmp"),
                                   sample(D, (1, 1, 1))])
        self.assertIsNone(result.best)
        self.assertEqual(result.unmeasured, (A, B, C))

    def test_timeout_unknown_and_future_measurements(self):
        result = review([A, B, C], [sample(A, (None, None, 1)),
                                   sample(C, (1, 1, 1), stamp=NOW+1)])
        self.assertIsNone(result.best)
        self.assertEqual(result.unavailable, (A,))
        self.assertEqual(result.unmeasured, (B, C))

    def test_stable_tie_break_and_rounding(self):
        result = review([B, A], [sample(B, (20, 21, None)),
                                 sample(A, (20, 21, None))])
        self.assertEqual(result.best, A)
        self.assertEqual(result.ranked[0].median_ms, 21)

    def test_empty_eligible(self):
        self.assertIsNone(review([], [sample(A, (1, 1, 1))]).best)

    def test_reject_bad_input(self):
        for eligible, rows in (
            ([A, A], []),
            (["invalid"], []),
            ([A], [sample(A, (1, 1, 1)), sample(A, (2, 2, 2))]),
            ([A], [sample(A, (True, 1, 1))]),
            ([A], [sample(A, (0, 1, 1))]),
            ([A], [sample(A, (3001, 1, 1))]),
            ([A], [sample(A, (1, 1))]),
            ([A], [sample(A, (1, 1, 1), stamp=-1)]),
            ([A], [sample(A, (1, 1, 1), method="unknown")]),
        ):
            with self.subTest(eligible=eligible, rows=rows):
                with self.assertRaises(ApiError):
                    review(eligible, rows)


if __name__ == "__main__":
    unittest.main()
