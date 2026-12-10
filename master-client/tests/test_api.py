import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

from wnt_master.api import ApiError, MasterApi


USER = str(uuid4())
DEVICE = str(uuid4())
TOKEN = "a" * 43
SERVER = str(uuid4())
REPORT = str(uuid4())
REPORT_FIELDS = {"id": REPORT, "user_id": USER, "device_id": DEVICE, "server_id": None,
                 "app_version": "1.2.3", "engine_version": "2.0", "engine": "amnezia",
                 "network": "wifi", "platform": "windows", "protocol": "wireguard",
                 "created_at": 1760000000, "status": "new",
                 "events": [{"code": "WNT-1001", "elapsed_ms": 250}]}
NEW_USER = str(uuid4())
SERVER_FIELDS = {"name": "Lab", "region": "EU", "endpoint": "vpn.example.org",
                 "port": 51820, "protocol": "wireguard"}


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
        elif self.path == "/v1/admin/revocations?limit=50&offset=0":
            self.send_json(200, self.server.removals)
        elif self.path.startswith("/v1/admin/diagnostics?limit=50&offset=0"):
            self.send_json(200, [row for row in self.server.reports
                                 if "&status=" not in self.path or self.path.endswith("&status=" + row["status"])])
        elif self.path == f"/v1/admin/users/{USER}/servers?limit=50&offset=0":
            self.send_json(200, [{**row, "granted": self.server.granted} for row in self.server.catalog])
        elif self.path == "/v1/admin/servers?limit=50&offset=0":
            self.send_json(200, self.server.catalog)
        elif self.path == "/v1/admin/users?limit=50&offset=0":
            self.send_json(200, self.server.accounts)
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
        elif self.path == "/v1/admin/users":
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            row = {"id": NEW_USER, "username": data["username"].lower(), "role": "user", "enabled": True}
            self.server.accounts.append(row)
            self.send_json(201, row)
        elif self.path == "/v1/admin/servers":
            fields = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            row = {**fields, "id": SERVER, "enabled": True}
            self.server.catalog = [row]
            self.send_json(201, row)
        elif self.path == "/v1/auth/logout":
            self.send_response(204)
            self.end_headers()
        elif self.path == f"/v1/admin/users/{USER}/devices/{DEVICE}/revoke":
            self.send_json(200, {"id": DEVICE, "platform": "windows", "enabled": False,
                                 "vpn_revocation": self.server.revocation})
        else:
            self.send_json(404, {})


    def _change_grant(self, granted):
        self.server.calls.append(("PUT" if granted else "DELETE", self.path))
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_json(401, {})
        elif self.path == f"/v1/admin/users/{USER}/servers/{SERVER}":
            self.server.granted = granted
            self.send_response(204)
            self.end_headers()
        else:
            self.send_json(404, {})

    def do_PUT(self):
        self._change_grant(True)

    def do_DELETE(self):
        self._change_grant(False)

    def do_PATCH(self):
        self.server.calls.append(("PATCH", self.path))
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_json(401, {})
        elif self.path == "/v1/admin/diagnostics/" + REPORT:
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.reports[0]["status"] = data["status"]
            self.send_json(200, self.server.reports[0])
        elif self.path == "/v1/admin/users/" + NEW_USER:
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            row = next(row for row in self.server.accounts if row["id"] == NEW_USER)
            row["enabled"] = data["enabled"]
            self.send_json(200, row)
        elif self.path == "/v1/admin/servers/" + SERVER and self.server.catalog:
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.catalog[0]["enabled"] = data["enabled"]
            self.send_json(200, self.server.catalog[0])
        else:
            self.send_json(404, {})


class MasterApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.calls = []
        self.server.catalog = []
        self.server.reports = [dict(REPORT_FIELDS)]
        self.server.removals = []
        self.server.accounts = [{"id": USER, "username": "demo", "role": "user", "enabled": True}]
        self.server.granted = False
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

    def test_server_catalog_workflow(self):
        self.login()
        self.assertEqual(self.api.servers(), ([], False))
        calls = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.create_server(**SERVER_FIELDS)
        with self.assertRaises(ApiError):
            self.api.create_server(**{**SERVER_FIELDS, "endpoint": "https://example.org"},
                                   confirmed=True)
        with self.assertRaises(ApiError):
            self.api.create_server(**{**SERVER_FIELDS, "port": True}, confirmed=True)
        self.assertEqual(calls, self.server.calls)
        row = self.api.create_server(**SERVER_FIELDS, confirmed=True)
        self.assertEqual(row["id"], SERVER)
        self.assertTrue(row["enabled"])
        self.assertEqual(self.api.servers()[0], [row])
        calls = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.set_server_enabled(SERVER, False)
        with self.assertRaises(ApiError):
            self.api.set_server_enabled("../users", False, confirmed=True)
        self.assertEqual(calls, self.server.calls)
        self.assertFalse(self.api.set_server_enabled(SERVER, False, confirmed=True)["enabled"])
        self.assertTrue(self.api.set_server_enabled(SERVER, True, confirmed=True)["enabled"])

    def test_duplicate_catalog_rows_rejected(self):
        self.login()
        row = {**SERVER_FIELDS, "id": SERVER, "enabled": True}
        self.server.catalog = [row, row]
        with self.assertRaises(ApiError):
            self.api.servers()

    def test_user_server_access_workflow(self):
        self.login()
        self.api.create_server(**SERVER_FIELDS, confirmed=True)
        self.assertFalse(self.api.user_server_access(USER)[0][0]["granted"])
        calls = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.set_user_server_access(USER, SERVER, True)
        with self.assertRaises(ApiError):
            self.api.set_user_server_access("../admin", SERVER, True, confirmed=True)
        with self.assertRaises(ApiError):
            self.api.set_user_server_access(USER, SERVER, "true", confirmed=True)
        self.assertEqual(calls, self.server.calls)
        self.api.set_user_server_access(USER, SERVER, True, confirmed=True)
        self.assertTrue(self.api.user_server_access(USER)[0][0]["granted"])
        self.api.set_user_server_access(USER, SERVER, False, confirmed=True)
        self.assertFalse(self.api.user_server_access(USER)[0][0]["granted"])

    def test_invalid_grant_inventory_is_rejected(self):
        self.login()
        self.api.create_server(**SERVER_FIELDS, confirmed=True)
        self.server.granted = "true"
        with self.assertRaises(ApiError):
            self.api.user_server_access(USER)

    def test_account_creation_and_state(self):
        self.login()
        before = list(self.server.calls)
        for username, password, confirmed in (
            ("Alice", "a" * 12, False), ("../admin", "a" * 12, True),
            ("Alice", "short", True),
        ):
            with self.assertRaises(ApiError):
                self.api.create_user(username, password, confirmed=confirmed)
        self.assertEqual(self.server.calls, before)
        row = self.api.create_user("Alice", "development-only-password", confirmed=True)
        self.assertEqual(row["username"], "alice")
        self.assertEqual(row["id"], NEW_USER)
        before = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.set_user_enabled(NEW_USER, False)
        with self.assertRaises(ApiError):
            self.api.set_user_enabled("../admin", False, confirmed=True)
        self.assertEqual(self.server.calls, before)
        self.assertFalse(self.api.set_user_enabled(NEW_USER, False, confirmed=True)["enabled"])
        self.assertTrue(self.api.set_user_enabled(NEW_USER, True, confirmed=True)["enabled"])
        self.assertEqual(len(self.api.users()[0]), 2)

    def test_diagnostics_status_workflow(self):
        self.login()
        self.assertEqual(self.api.diagnostics(), ([REPORT_FIELDS], False))
        self.assertEqual(self.api.diagnostics(status="resolved"), ([], False))
        before = list(self.server.calls)
        with self.assertRaises(ApiError):
            self.api.set_report_status(REPORT, "resolved")
        with self.assertRaises(ApiError):
            self.api.set_report_status("../users", "resolved", confirmed=True)
        with self.assertRaises(ApiError):
            self.api.diagnostics(status="new&limit=100")
        self.assertEqual(before, self.server.calls)
        row = self.api.set_report_status(REPORT, "investigating", confirmed=True)
        self.assertEqual(row["status"], "investigating")
        self.assertEqual(self.api.diagnostics(status="investigating")[0], [row])
        self.assertEqual(self.api.diagnostics(status="new"), ([], False))

    def test_diagnostics_reconstructs_allowlisted_data(self):
        self.login()
        self.server.reports[0] = {**REPORT_FIELDS, "raw_config": "not for display",
                                  "events": [{"code": "WNT-1001", "elapsed_ms": 250,
                                              "raw": "not for display"}]}
        self.assertEqual(self.api.diagnostics()[0], [REPORT_FIELDS])
        for bad in ({"events": [{"code": "arbitrary text", "elapsed_ms": 0}]},
                    {"events": [{"code": "WNT-1001", "elapsed_ms": True}]},
                    {"created_at": -1}, {"status": "unknown"}, {"app_version": "raw log"}):
            self.server.reports[0] = {**REPORT_FIELDS, **bad}
            with self.assertRaises(ApiError):
                self.api.diagnostics()
        self.server.reports = [REPORT_FIELDS, REPORT_FIELDS]
        with self.assertRaises(ApiError):
            self.api.diagnostics()

    def test_revocation_inventory(self):
        self.login()
        row = {"intent_id": REPORT, "user_id": USER, "device_id": DEVICE,
               "server_id": SERVER, "revision": 2, "status": "pending_agent",
               "result_status": None, "observed_at": None, "imported_at": None}
        self.server.removals = [row]
        self.assertEqual(self.api.revocations(), ([row], False))
        observation = {**row, "status": "live_removal_observed_only",
                       "result_status": "already_absent_from_live_interface",
                       "observed_at": 1760000000, "imported_at": 1760000001}
        self.server.removals = [observation]
        self.assertEqual(self.api.revocations(), ([observation], False))
        for bad in ({**row, "observed_at": 1760000000},
                    {**observation, "result_status": "unknown"},
                    {**row, "revision": True}, {**row, "status": "permanently_revoked"}):
            self.server.removals = [bad]
            with self.assertRaises(ApiError):
                self.api.revocations()
        self.server.removals = [row, row]
        with self.assertRaises(ApiError):
            self.api.revocations()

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
