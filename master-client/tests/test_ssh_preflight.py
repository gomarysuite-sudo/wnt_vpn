import socket
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import paramiko

from wnt_master.api import ApiError
from wnt_master.ssh_preflight import PROBE, SESSION_TIMEOUT, _fingerprint, _parse, probe
from wnt_master.host_inventory import INVENTORY_PROBE

RESPONSE = (b"kernel=Linux\narch=x86_64\nuid=0\nos=ubuntu\nversion=\"24.04\"\n"
            b"privileged=yes\ndocker=no\napt=yes\n")


class FixtureServer(paramiko.ServerInterface):
    def __init__(self, password):
        self.password = password
        self.auth_attempts = 0
        self.commands = []
        self.ready = threading.Event()
        self.expected_command = PROBE.encode('ascii')
        self.response = RESPONSE

    def check_auth_password(self, username, password):
        self.auth_attempts += 1
        return (paramiko.AUTH_SUCCESSFUL if username == "lab" and password == self.password
                else paramiko.AUTH_FAILED)

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.commands.append(command)
        self.ready.set()
        return command == self.expected_command


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.key = paramiko.RSAKey.generate(2048)
        self.password = uuid4().hex
        self.server = FixtureServer(self.password)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(12)
        self.port = self.listener.getsockname()[1]
        self.errors = []

        def serve():
            transport = None
            try:
                connection, _ = self.listener.accept()
                with connection:
                    transport = paramiko.Transport(connection)
                    transport.add_server_key(self.key)
                    transport.start_server(server=self.server)
                    channel = transport.accept(10)
                    if channel is None:
                        return
                    if not self.server.ready.wait(8):
                        raise RuntimeError("No fixed command")
                    channel.sendall(self.server.response)
                    channel.send_exit_status(0)
                    channel.shutdown_write()
                    # Wait for the client to consume output and exit status and
                    # close its channel. Closing the TCP transport immediately
                    # can discard queued SSH packets on Linux.
                    deadline = time.monotonic() + 10
                    while not channel.closed and transport.is_active():
                        if time.monotonic() >= deadline:
                            raise RuntimeError("Client did not close SSH channel")
                        time.sleep(0.02)
            except (OSError, EOFError, paramiko.SSHException):
                # Host-key rejection can close during initial negotiation.
                if self.server.auth_attempts:
                    self.errors.append("Fixture connection failed after authentication")
            except Exception:
                self.errors.append("Unexpected SSH fixture failure")
            finally:
                if transport:
                    transport.close()

        self.worker = threading.Thread(target=serve, daemon=True)

    def tearDown(self):
        self.listener.close()
        if self.worker.ident is not None:
            self.worker.join(15)
            self.assertFalse(self.worker.is_alive())
        self.assertEqual(self.errors, [])

    def test_real_ssh_preflight(self):
        self.worker.start()
        report = probe("127.0.0.1", self.port, "lab", self.password,
                       _fingerprint(self.key), confirmed=True)
        self.assertTrue(report.ready_for_review)
        self.assertFalse(report.docker_present)
        self.assertEqual(self.server.auth_attempts, 1)
        self.assertEqual(self.server.commands, [PROBE.encode("ascii")])
        self.assertNotIn(self.password, repr(report))

    def test_inventory_over_real_ssh_transport(self):
        self.server.expected_command = INVENTORY_PROBE.encode("ascii")
        self.server.response = RESPONSE + (
            b"inventory=1\nram_mib=4096\ncpu_count=4\nroot_disk_mib=12000\n"
            b"socket=tcp/22\nsocket=udp/51820\n"
            b"docker_disk_mib=8000\ncontainers=0\ndaemon=absent\ninventory_end=1\n")
        self.worker.start()
        report = probe("127.0.0.1", self.port, "lab", self.password,
                       _fingerprint(self.key), confirmed=True, inventory=True)
        self.assertIn(("udp", 51820), report.facts.occupied)
        self.assertEqual(report.facts.available_disk_mib, 8000)
        self.assertEqual(self.server.commands, [INVENTORY_PROBE.encode("ascii")])

    def test_wrong_host_key_never_sends_password(self):
        self.worker.start()
        with self.assertRaisesRegex(ApiError, "host key mismatch"):
            probe("127.0.0.1", self.port, "lab", self.password,
                  _fingerprint(paramiko.RSAKey.generate(2048)), confirmed=True)
        self.assertEqual(self.server.auth_attempts, 0)
        self.assertEqual(self.server.commands, [])

    def test_no_connection_without_approval_or_valid_target(self):
        with patch("wnt_master.ssh_preflight.socket.create_connection") as connect:
            with self.assertRaises(ApiError):
                probe("127.0.0.1", self.port, "lab", self.password, _fingerprint(self.key))
            with self.assertRaises(ApiError):
                probe("example.org", self.port, "lab", self.password,
                      _fingerprint(self.key), confirmed=True)
            connect.assert_not_called()

    def test_auth_failure_diagnostic_is_sanitized_and_no_session_opened(self):
        with patch("wnt_master.ssh_preflight.socket.create_connection"), patch(
                "paramiko.Transport") as constructor:
            transport = constructor.return_value
            transport.get_remote_server_key.return_value = self.key
            transport.auth_password.side_effect = paramiko.AuthenticationException(
                "Untrusted error with " + self.password)
            with self.assertRaisesRegex(ApiError, "SSH password authentication rejected") as caught:
                probe("127.0.0.1", self.port, "lab", self.password,
                      _fingerprint(self.key), confirmed=True)
            self.assertNotIn(self.password, str(caught.exception))
            transport.open_session.assert_not_called()
            transport.auth_password.assert_called_once_with("lab", self.password, fallback=False)

    def test_session_refusal_uses_fixed_reason_without_peer_text(self):
        with patch("wnt_master.ssh_preflight.socket.create_connection"), patch(
                "paramiko.Transport") as constructor:
            transport = constructor.return_value
            transport.get_remote_server_key.return_value = self.key
            transport.is_authenticated.return_value = True
            transport.open_session.side_effect = paramiko.ChannelException(
                1, "Untrusted remote text " + self.password)
            with self.assertRaisesRegex(ApiError, "SSH session refused: administratively prohibited") as caught:
                probe("127.0.0.1", self.port, "lab", self.password,
                      _fingerprint(self.key), confirmed=True)
            self.assertNotIn(self.password, str(caught.exception))
            transport.auth_password.assert_called_once_with("lab", self.password, fallback=False)

    def test_session_transport_failure_does_not_retry_authentication(self):
        with patch("wnt_master.ssh_preflight.socket.create_connection") as connect, patch(
                "paramiko.Transport") as constructor:
            transport = constructor.return_value
            transport.get_remote_server_key.return_value = self.key
            transport.is_authenticated.return_value = True
            transport.open_session.side_effect = paramiko.SSHException("private remote error")
            with self.assertRaisesRegex(ApiError, "during session") as caught:
                probe("127.0.0.1", self.port, "lab", self.password,
                      _fingerprint(self.key), confirmed=True)
            self.assertNotIn("private remote error", str(caught.exception))
            connect.assert_called_once()
            transport.auth_password.assert_called_once_with("lab", self.password, fallback=False)
            transport.open_session.assert_called_once_with(timeout=SESSION_TIMEOUT)
            transport.close.assert_called()

    def test_strict_probe_output(self):
        self.assertFalse(_parse(RESPONSE.replace(b"24.04", b"99.00")).supported)
        self.assertFalse(_parse(RESPONSE.replace(b"privileged=yes", b"privileged=no")).ready_for_review)
        for value in (RESPONSE + b"uid=1\n", RESPONSE + b"password=secret\n",
                      RESPONSE.replace(b"docker=no", b"docker=maybe")):
            with self.assertRaises(ApiError):
                _parse(value)


if __name__ == "__main__":
    unittest.main()
