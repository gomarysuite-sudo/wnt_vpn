import base64
import unittest
from unittest.mock import patch
from uuid import uuid4

from wnt_user.api import ApiError, UserApi


class UserClientTests(unittest.TestCase):
    def setUp(self):
        self.api = UserApi("http://127.0.0.1:8000", allow_local_http=True)
        self.account = {"id": str(uuid4()), "username": "alice", "role": "user", "enabled": True}
        self.session = {"access_token": "a" * 43, "token_type": "bearer", "user": self.account}

    def test_transport(self):
        for origin in ("http://example.org", "http://127.0.0.1",
                       "https://user:pass@example.org", "https://example.org/path"):
            with self.assertRaises(ApiError):
                UserApi(origin)
        with self.assertRaises(ApiError):
            UserApi("http://example.org", allow_local_http=True)

    def test_login_and_logout(self):
        with patch.object(self.api, "_request", side_effect=[self.session, self.account, None]) as request:
            self.assertEqual(self.api.login("Alice", "test-password"),
                             {"id": self.account["id"], "username": "alice"})
            self.api.logout()
            self.assertIsNone(self.api._token)
            self.assertEqual([call.args[1] for call in request.call_args_list],
                             ["/v1/auth/login", "/v1/auth/me", "/v1/auth/logout"])

    def test_admin_response_rejected(self):
        session = {**self.session, "user": {**self.account, "role": "admin"}}
        with patch.object(self.api, "_request", side_effect=[session, None]) as request:
            with self.assertRaises(ApiError):
                self.api.login("Alice", "test-password")
            self.assertIsNone(self.api._token)
            self.assertEqual(request.call_args.args[1], "/v1/auth/logout")

    def test_catalog_and_explicit_enrollment(self):
        row = {"id": str(uuid4()), "name": "Lab", "region": "DE",
               "endpoint": "192.0.2.1", "port": 51820,
               "protocol": "wireguard", "enabled": True}
        with patch.object(self.api, "_request", return_value=[row]):
            self.assertEqual(self.api.servers(), ([row], False))
        with patch.object(self.api, "_request", return_value=[{**row, "enabled": False}]):
            with self.assertRaises(ApiError):
                self.api.servers()
        with patch.object(self.api, "_request") as request:
            with self.assertRaises(ApiError):
                self.api.register_device("windows")
            request.assert_not_called()


    def test_confirmed_peer_registration_only_sends_public_key(self):
        device, server, intent = (str(uuid4()) for _ in range(3))
        key = base64.b64encode(bytes(range(1, 33))).decode("ascii")
        response = {"id": intent, "device_id": device, "server_id": server,
                    "public_key": key, "desired_action": "add",
                    "revision": 1, "applied": False}
        with patch.object(self.api, "_request", return_value=response) as request:
            self.assertEqual(self.api.request_peer_registration(
                device, server, key, confirmed=True),
                {"id": intent, "device_id": device, "server_id": server,
                 "revision": 1, "state": "pending_provisioning"})
            request.assert_called_once_with("POST", f"/v1/devices/{device}/peers/{server}",
                                            payload={"public_key": key}, expected=202)

    def test_peer_registration_rejects_bad_input_without_network(self):
        device, server = str(uuid4()), str(uuid4())
        key = base64.b64encode(bytes(range(1, 33))).decode("ascii")
        with patch.object(self.api, "_request") as request:
            for d, s, k, confirmed in (
                (device, server, key, False), (device, server, key, 1),
                ("../devices", server, key, True),
                (device, "wrong-server", key, True),
                (device, server, "not a key", True),
                (device, server, base64.b64encode(bytes(32)).decode(), True),
                (device, server, key[:-1] + "A", True),
            ):
                with self.subTest(d=d, s=s, confirmed=confirmed):
                    with self.assertRaises(ApiError):
                        self.api.request_peer_registration(d, s, k, confirmed=confirmed)
            request.assert_not_called()

    def test_peer_registration_rejects_unverified_response(self):
        device, server = str(uuid4()), str(uuid4())
        key = base64.b64encode(bytes(range(1, 33))).decode("ascii")
        response = {"id": str(uuid4()), "device_id": device, "server_id": server,
                    "public_key": key, "desired_action": "add",
                    "revision": 1, "applied": False}
        for change in ({"applied": True}, {"applied": 0}, {"revision": True},
                       {"revision": 2}, {"desired_action": "remove"},
                       {"device_id": str(uuid4())}, {"server_id": str(uuid4())},
                       {"public_key": "wrong"}, {"id": "invalid"}):
            with self.subTest(change=change):
                with patch.object(self.api, "_request", return_value={**response, **change}):
                    with self.assertRaises(ApiError):
                        self.api.request_peer_registration(device, server, key, confirmed=True)


if __name__ == "__main__":
    unittest.main()
