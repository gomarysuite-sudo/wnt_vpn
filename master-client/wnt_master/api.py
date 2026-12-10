"""Development Master API client. No VPN engine or local privileged operations."""
import http.client
import ipaddress
import json
import re
import ssl
from urllib.parse import urlsplit
from uuid import UUID


class ApiError(Exception):
    """Sanitized error; never display server-provided error text or credentials."""


def identifier(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ApiError("Invalid identifier") from None
    return value


class MasterApi:
    def __init__(self, origin, *, allow_local_http=False):
        try:
            url = urlsplit(origin)
            port = url.port
            if (not url.hostname or url.username is not None or url.password is not None
                    or url.path not in ("", "/") or url.query or url.fragment):
                raise ValueError()
            if url.scheme != "https" and not (
                allow_local_http and url.scheme == "http" and
                url.hostname in ("127.0.0.1", "::1")
            ):
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ApiError("Use HTTPS or explicitly enabled local test HTTP") from None
        self._url = url
        self._port = port
        self._token = None

    def _request(self, method, path, *, payload=None, authenticated=True, expected=200):
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if authenticated:
            if self._token is None:
                raise ApiError("Administrator login required")
            headers["Authorization"] = "Bearer " + self._token
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        connection = None
        try:
            if self._url.scheme == "https":
                connection = http.client.HTTPSConnection(
                    self._url.hostname, self._port, timeout=8,
                    context=ssl.create_default_context())
            else:
                connection = http.client.HTTPConnection(
                    self._url.hostname, self._port, timeout=8)
            # Direct connection; no environment proxy or redirect following.
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            if response.status != expected:
                if response.status == 401:
                    self._token = None
                raise ApiError("Controller rejected request (HTTP %d)" % response.status)
            data = response.read(262145)
            if len(data) > 262144:
                raise ApiError("Controller response too large")
            if expected == 204:
                return None
            if response.headers.get_content_type() != "application/json":
                raise ApiError("Unexpected controller response type")
            return json.loads(data)
        except (OSError, http.client.HTTPException, UnicodeError, ValueError):
            raise ApiError("Controller unavailable or invalid response") from None
        finally:
            if connection is not None:
                connection.close()

    def login(self, username, password, code):
        if self._token is not None:
            raise ApiError("Log out before starting another session")
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            raise ApiError("Six-digit MFA code required")
        data = self._request("POST", "/v1/auth/login",
                             payload={"username": username, "password": password,
                                      "totp_code": code}, authenticated=False)
        if not isinstance(data, dict):
            raise ApiError("Invalid login response")
        token = data.get("access_token")
        user = data.get("user")
        if (not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
                or data.get("token_type") != "bearer"):
            raise ApiError("Invalid login response")
        self._token = token
        if (not isinstance(user, dict) or user.get("role") != "admin"
                or user.get("enabled") is not True):
            try:
                self.logout()
            except ApiError:
                pass
            raise ApiError("Administrator account required")

    def logout(self):
        try:
            if self._token is not None:
                self._request("POST", "/v1/auth/logout", expected=204)
        finally:
            self._token = None

    @staticmethod
    def _page(offset):
        if type(offset) is not int or not 0 <= offset <= 100000:
            raise ApiError("Invalid page")
        return "?limit=50&offset=" + str(offset)

    def users(self, offset=0):
        data = self._request("GET", "/v1/admin/users" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid users response")
        output = []
        for row in data:
            if (not isinstance(row, dict) or not isinstance(row.get("username"), str)
                    or len(row["username"]) > 128 or type(row.get("enabled")) is not bool
                    or row.get("role") not in ("admin", "user")):
                raise ApiError("Invalid user record")
            if row["role"] == "user":
                output.append({"id": identifier(row.get("id")), "username": row["username"],
                               "enabled": row["enabled"]})
        return output, len(data) == 50

    @staticmethod
    def _device(row):
        if (not isinstance(row, dict) or not isinstance(row.get("platform"), str)
                or len(row["platform"]) > 32 or type(row.get("enabled")) is not bool):
            raise ApiError("Invalid device record")
        return {"id": identifier(row.get("id")), "platform": row["platform"],
                "enabled": row["enabled"]}

    def devices(self, user_id, offset=0):
        data = self._request("GET", "/v1/admin/users/" + identifier(user_id)
                             + "/devices" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid devices response")
        return [self._device(row) for row in data], len(data) == 50

    def revoke(self, user_id, device_id, *, confirmed=False):
        if confirmed is not True:
            raise ApiError("Explicit device revocation confirmation required")
        user_id, device_id = identifier(user_id), identifier(device_id)
        data = self._request("POST", "/v1/admin/users/" + user_id
                             + "/devices/" + device_id + "/revoke")
        row = self._device(data)
        if (row["id"] != device_id or row["enabled"] is not False
                or data.get("vpn_revocation") not in ("pending_agent", "not_applicable")):
            raise ApiError("Unverified result; refresh device list")
        return {**row, "vpn_revocation": data["vpn_revocation"]}


    @staticmethod
    def _server_fields(name, region, endpoint, port, protocol):
        if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 100
                or not isinstance(region, str) or not 1 <= len(region.strip()) <= 64
                or any(not c.isprintable() for c in name + region)
                or not isinstance(endpoint, str) or not 1 <= len(endpoint) <= 253
                or type(port) is not int or not 1 <= port <= 65535
                or protocol not in ("amneziawg", "wireguard", "vless", "openvpn",
                                    "openvpn-cloak", "openvpn-shadowsocks", "ikev2")):
            raise ApiError("Invalid server fields")
        try:
            host = str(ipaddress.ip_address(endpoint))
            if "%" in host:
                raise ApiError("Scoped IP addresses are unsupported")
        except ValueError:
            host = endpoint.lower().rstrip(".")
            if not host or any(not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")):
                raise ApiError("Expected IP address or DNS hostname") from None
        return {"name": name.strip(), "region": region.strip(), "endpoint": host,
                "port": port, "protocol": protocol}

    @classmethod
    def _server(cls, row):
        if not isinstance(row, dict) or type(row.get("enabled")) is not bool:
            raise ApiError("Invalid server record")
        fields = cls._server_fields(*(row.get(k) for k in
            ("name", "region", "endpoint", "port", "protocol")))
        return {**fields, "id": identifier(row.get("id")), "enabled": row["enabled"]}

    def servers(self, offset=0):
        data = self._request("GET", "/v1/admin/servers" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid server inventory")
        rows = [self._server(row) for row in data]
        if len({row["id"] for row in rows}) != len(rows):
            raise ApiError("Duplicate server identifiers")
        return rows, len(data) == 50

    def create_server(self, name, region, endpoint, port, protocol, *, confirmed=False):
        if confirmed is not True:
            raise ApiError("Explicit catalog registration confirmation required")
        fields = self._server_fields(name, region, endpoint, port, protocol)
        data = self._request("POST", "/v1/admin/servers", payload=fields, expected=201)
        row = self._server(data)
        if any(row[key] != value for key, value in fields.items()):
            raise ApiError("Unverified registration result; refresh catalog")
        return row

    def set_server_enabled(self, server_id, enabled, *, confirmed=False):
        if confirmed is not True or type(enabled) is not bool:
            raise ApiError("Explicit catalog state change confirmation required")
        server_id = identifier(server_id)
        data = self._request("PATCH", "/v1/admin/servers/" + server_id,
                             payload={"enabled": enabled})
        row = self._server(data)
        if row["id"] != server_id or row["enabled"] is not enabled:
            raise ApiError("Unverified catalog state; refresh catalog")
        return row


    def user_server_access(self, user_id, offset=0):
        data = self._request("GET", "/v1/admin/users/" + identifier(user_id)
                             + "/servers" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid access inventory")
        rows = []
        for record in data:
            row = self._server(record)
            if type(record.get("granted")) is not bool:
                raise ApiError("Invalid access state")
            rows.append({**row, "granted": record["granted"]})
        if len({row["id"] for row in rows}) != len(rows):
            raise ApiError("Duplicate server identifiers")
        return rows, len(data) == 50

    def set_user_server_access(self, user_id, server_id, granted, *, confirmed=False):
        if confirmed is not True or type(granted) is not bool:
            raise ApiError("Explicit access change confirmation required")
        path = "/v1/admin/users/" + identifier(user_id) + "/servers/" + identifier(server_id)
        self._request("PUT" if granted else "DELETE", path, expected=204)


    @staticmethod
    def _regular_user(row):
        if (not isinstance(row, dict) or row.get("role") != "user"
                or type(row.get("enabled")) is not bool
                or not isinstance(row.get("username"), str)
                or not re.fullmatch(r"[a-z0-9_.-]{3,64}", row["username"])):
            raise ApiError("Invalid account response")
        return {"id": identifier(row.get("id")), "username": row["username"],
                "enabled": row["enabled"]}

    def create_user(self, username, password, *, confirmed=False):
        if confirmed is not True:
            raise ApiError("Explicit account creation confirmation required")
        if (not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username)
                or not isinstance(password, str) or not 12 <= len(password) <= 256):
            raise ApiError("Invalid username or password length")
        row = self._regular_user(self._request(
            "POST", "/v1/admin/users", payload={"username": username, "password": password},
            expected=201))
        if row["username"] != username.lower() or not row["enabled"]:
            raise ApiError("Unverified account creation; refresh inventory")
        return row

    def set_user_enabled(self, user_id, enabled, *, confirmed=False):
        if confirmed is not True or type(enabled) is not bool:
            raise ApiError("Explicit account state change confirmation required")
        user_id = identifier(user_id)
        row = self._regular_user(self._request(
            "PATCH", "/v1/admin/users/" + user_id, payload={"enabled": enabled}))
        if row["id"] != user_id or row["enabled"] is not enabled:
            raise ApiError("Unverified account state; refresh inventory")
        return row


    REPORT_STATES = ("new", "investigating", "resolved")

    @classmethod
    def _report(cls, data):
        # Reconstruct only allowed fields. Never render arbitrary controller text.
        if not isinstance(data, dict):
            raise ApiError("Invalid diagnostic report")
        row = {key: identifier(data.get(key)) for key in ("id", "user_id", "device_id")}
        row["server_id"] = (None if data.get("server_id") is None
                            else identifier(data["server_id"]))
        enums = {
            "status": cls.REPORT_STATES,
            "platform": ("windows", "android", "linux", "macos", "ios"),
            "network": ("wifi", "ethernet", "mobile", "unknown"),
            "engine": ("amnezia", "sing-box", "xray"),
            "protocol": ("amneziawg", "wireguard", "vless", "openvpn",
                         "openvpn-cloak", "openvpn-shadowsocks", "ikev2"),
        }
        for key, allowed in enums.items():
            if data.get(key) not in allowed:
                raise ApiError("Invalid diagnostic classification")
            row[key] = data[key]
        for key in ("app_version", "engine_version"):
            value = data.get(key)
            if (not isinstance(value, str) or len(value) > 32
                    or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,4}(?:[-+][A-Za-z0-9.-]{1,16})?", value)):
                raise ApiError("Invalid diagnostic version")
            row[key] = value
        created = data.get("created_at")
        if type(created) is not int or not 0 <= created <= 253402300799:
            raise ApiError("Invalid diagnostic timestamp")
        row["created_at"] = created
        events = data.get("events")
        if not isinstance(events, list) or not 1 <= len(events) <= 100:
            raise ApiError("Invalid diagnostic events")
        codes = tuple("WNT-%d" % n for n in range(1001, 1013))
        row["events"] = []
        for event in events:
            if (not isinstance(event, dict) or event.get("code") not in codes
                    or type(event.get("elapsed_ms")) is not int
                    or not 0 <= event["elapsed_ms"] <= 3600000):
                raise ApiError("Invalid diagnostic event")
            row["events"].append({"code": event["code"], "elapsed_ms": event["elapsed_ms"]})
        return row

    def diagnostics(self, offset=0, status=None):
        path = "/v1/admin/diagnostics" + self._page(offset)
        if status is not None:
            if status not in self.REPORT_STATES:
                raise ApiError("Invalid diagnostic status")
            path += "&status=" + status
        data = self._request("GET", path)
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid diagnostic inventory")
        rows = [self._report(row) for row in data]
        if (len({row["id"] for row in rows}) != len(rows)
                or status is not None and any(row["status"] != status for row in rows)):
            raise ApiError("Inconsistent diagnostic inventory")
        return rows, len(data) == 50

    def set_report_status(self, report_id, status, *, confirmed=False):
        if confirmed is not True or status not in self.REPORT_STATES:
            raise ApiError("Explicit diagnostic status confirmation required")
        report_id = identifier(report_id)
        row = self._report(self._request("PATCH", "/v1/admin/diagnostics/" + report_id,
                                        payload={"status": status}))
        if row["id"] != report_id or row["status"] != status:
            raise ApiError("Unverified diagnostic status; refresh inventory")
        return row


    def revocations(self, offset=0):
        data = self._request("GET", "/v1/admin/revocations" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid revocation inventory")
        rows = []
        for record in data:
            if not isinstance(record, dict):
                raise ApiError("Invalid revocation record")
            row = {k: identifier(record.get(k)) for k in
                   ("intent_id", "user_id", "device_id", "server_id")}
            revision = record.get("revision")
            if type(revision) is not int or not 1 <= revision <= 2147483647:
                raise ApiError("Invalid removal revision")
            status = record.get("status")
            result, observed, imported = (record.get(k) for k in
                                           ("result_status", "observed_at", "imported_at"))
            if status == "pending_agent":
                if any(v is not None for v in (result, observed, imported)):
                    raise ApiError("Inconsistent pending removal")
            elif status == "live_removal_observed_only":
                if (result not in ("removed_from_live_interface",
                                   "already_absent_from_live_interface")
                        or type(observed) is not int or type(imported) is not int
                        or not 0 <= observed <= 253402300799
                        or not 0 <= imported <= 253402300799):
                    raise ApiError("Invalid removal observation")
            else:
                raise ApiError("Unknown removal status")
            rows.append({**row, "revision": revision, "status": status,
                         "result_status": result, "observed_at": observed,
                         "imported_at": imported})
        if len({r["intent_id"] for r in rows}) != len(rows):
            raise ApiError("Duplicate removal identifiers")
        return rows, len(data) == 50
