import socket
import threading
import unittest
from unittest.mock import patch
from uuid import UUID

from wnt_user.api import ApiError
from wnt_user.protocol_health import (
    ProfileIdentity, ProfileLatency, ProtocolObservation, review_protocols,
)
from wnt_user.tcp_probe_lab import LabEndpoint, run_lab, _clock_ms

A = str(UUID(int=1))
B = str(UUID(int=2))
VERSION = str(UUID(int=3))


class TcpProbeLabTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict("os.environ", {"WNT_LATENCY_LAB": "1"})
        env.start()
        self.addCleanup(env.stop)

    def test_real_loopback_connections_and_refused_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed:
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            closed.bind(("127.0.0.1", 0))
            result = run_lab([
                LabEndpoint(A, "127.0.0.1", listener.getsockname()[1]),
                LabEndpoint(B, "127.0.0.1", closed.getsockname()[1]),
            ], network_generation="lab1", confirmed=True)
            self.assertEqual(result.recommendation.best, A)
            self.assertEqual(result.recommendation.unavailable, (B,))
            self.assertEqual(result.measurements[1].samples_ms, (None, None, None))
            self.assertTrue(all(1 <= n <= 1000 for n in result.measurements[0].samples_ms))
            self.assertEqual(result.measurements[0].method, "tcp_connect")
            # Verify three actual connections, each closed with no payload.
            listener.settimeout(2)
            for _ in range(3):
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(2)
                    self.assertEqual(conn.recv(1), b"")
            profile = ProfileIdentity(A, "vless", VERSION)
            review = review_protocols([profile], [
                ProtocolObservation(profile, "lab1", _clock_ms(), "transport_reachable")
            ], [ProfileLatency(profile, result.measurements[0])],
                method="authenticated_probe", network_generation="lab1", now_ms=_clock_ms())
            self.assertIsNone(review.recommendation.best)

    def test_validation_precedes_socket_operations(self):
        valid = LabEndpoint(A, "127.0.0.1", 12345)
        for targets in (
            [], [valid, LabEndpoint(B, "192.0.2.1", 443)],
            [valid, LabEndpoint(B, "localhost", 443)],
            [valid, LabEndpoint(B, "127.0.0.1", 12345)],
            [valid, LabEndpoint(A, "127.0.0.1", 12346)],
            [LabEndpoint(A, "127.0.0.1", True)],
            [LabEndpoint(A, "::ffff:127.0.0.1", 12345)],
        ):
            with self.subTest(targets=targets), patch("wnt_user.tcp_probe_lab.socket.socket") as sock:
                with self.assertRaises(ApiError):
                    run_lab(targets, network_generation="lab1", confirmed=True)
                sock.assert_not_called()

    def test_explicit_approval_and_cancellation(self):
        targets = [LabEndpoint(A, "127.0.0.1", 12345)]
        with patch("wnt_user.tcp_probe_lab.socket.socket") as sock:
            with self.assertRaises(ApiError):
                run_lab(targets, network_generation="lab1")
            with patch.dict("os.environ", {"WNT_LATENCY_LAB": "0"}):
                with self.assertRaises(ApiError):
                    run_lab(targets, network_generation="lab1", confirmed=True)
            cancel = threading.Event()
            cancel.set()
            with self.assertRaisesRegex(ApiError, "cancelled"):
                run_lab(targets, network_generation="lab1", confirmed=True, cancel=cancel)
            sock.assert_not_called()

    def test_cancel_during_batch_discards_partial_results(self):
        cancel = threading.Event()

        def sample(*_):
            cancel.set()
            return 1

        with patch("wnt_user.tcp_probe_lab._measure", side_effect=sample) as probe:
            with self.assertRaisesRegex(ApiError, "cancelled"):
                run_lab([LabEndpoint(A, "127.0.0.1", 12345)],
                        network_generation="lab1", confirmed=True, cancel=cancel)
            self.assertEqual(probe.call_count, 1)


if __name__ == "__main__":
    unittest.main()
