"""Development Master API client. No VPN engine or local privileged operations."""
import http.client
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
