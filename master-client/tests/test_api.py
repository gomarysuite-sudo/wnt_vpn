import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

from wnt_master.api import ApiError, MasterApi


USER = str(uuid4())
DEVICE = str(uuid4())
TOKEN = "a" * 43


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.calls.append(("GET", self.path))
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_json(401, {})
        elif self.path == "/v1/admin/users?limit=50&offset=0":
            self.send_json(200, [{"id": USER, "username": "demo", "role": "user", "enabled": True}])
        elif self.path == f"/v1/admin/users/{USER}/devices?limit=50&offset=0":
            self.send_json(200, [{"id": DEVICE, "platform": "windows", "enabled": True}])
        else:
            self.send_json(404, {})

    def do_POST(self):
        self.server.calls.append(("POST", self.path))
        if self.path == "/v1/auth/login":
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if data.get("totp_code") != "123456":
                self.send_json(401, {})
            else:
                self.send_json(200, {"access_token": TOKEN, "token_type": "bearer",
                                     "user": {"role": self.server.role, "enabled": True}})
        elif self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_json(401, {})
        elif self.path == "/v1/auth/logout":
            self.send_response(204)
            self.end_headers()
        elif self.path == f"/v1/admin/users/{USER}/devices/{DEVICE}/revoke":
            self.send_json(200, {"id": DEVICE, "platform": "windows", "enabled": False,
                                 "vpn_revocation": self.server.revocation})
        else:
            self.send_json(404, {})


class MasterApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.calls = []
        self.server.role = "admin"
        self.server.revocation = "pending_agent"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.api = MasterApi(self.origin, allow_local_http=True)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def login(self):
        self.api.login("master", "test-password", "123456")

    def test_device_workflow(self):
        self.login()
        users, more = self.api.users()
        self.assertEqual(users[0]["id"], USER)
        self.assertFalse(more)
        devices, more = self.api.devices(USER)
        self.assertEqual(devices[0]["id"], DEVICE)
        self.assertFalse(more)
        calls = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.revoke(USER, DEVICE)
        self.assertEqual(calls, self.server.calls)
        result = self.api.revoke(USER, DEVICE, confirmed=True)
        self.assertFalse(result["enabled"])
        self.assertEqual(result["vpn_revocation"], "pending_agent")
        self.api.logout()
        with self.assertRaises(ApiError):
            self.api.users()

    def test_regular_user_login_is_rejected_and_logged_out(self):
        self.server.role = "user"
        with self.assertRaises(ApiError):
            self.login()
        self.assertIn(("POST", "/v1/auth/logout"), self.server.calls)
        with self.assertRaises(ApiError):
            self.api.users()

    def test_invalid_inputs_never_send_request(self):
        with self.assertRaises(ApiError):
            self.api.login("master", "pw", "invalid")
        self.assertEqual(self.server.calls, [])
        self.login()
        before = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.devices("../users")
        with self.assertRaises(ApiError):
            self.api.users(-1)
        self.assertEqual(before, self.server.calls)

    def test_unknown_revocation_result_is_not_success(self):
        self.login()
        self.server.revocation = "permanently_revoked"
        with self.assertRaises(ApiError):
            self.api.revoke(USER, DEVICE, confirmed=True)

    def test_transport(self):
        for origin in (self.origin, "http://example.org", "https://user:pass@example.org",
                       "https://example.org/path", "https://example.org?token=x"):
            with self.assertRaises(ApiError):
                MasterApi(origin)
        with self.assertRaises(ApiError):
            MasterApi("http://example.org", allow_local_http=True)
        MasterApi("https://example.org")


if __name__ == "__main__":
    unittest.main()
