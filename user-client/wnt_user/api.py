"""Separate regular-user client. Catalog authorization is not VPN connectivity."""
import base64
import binascii
import hashlib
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


class UserApi:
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

    def controller_identity(self):
        """Stable identity of the explicitly configured controller origin.

        This is not a certificate pin or proof of a server installation's
        identity. HTTPS verification still occurs on each request.
        """
        host = self._url.hostname
        try:
            host = str(ipaddress.ip_address(host))
            if "%" in host:
                raise ValueError()
        except ValueError:
            try:
                host = host.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                raise ApiError("Invalid controller host") from None
            if (not host or len(host) > 253 or any(not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split("."))):
                raise ApiError("Invalid controller host")
        port = self._port if self._port is not None else (443 if self._url.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ApiError("Invalid controller port")
        return hashlib.sha256(json.dumps(
            ["WNT-controller-origin-v1", self._url.scheme, host, port],
            separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()

    def _request(self, method, path, *, payload=None, authenticated=True, expected=200):
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if authenticated:
            if self._token is None:
                raise ApiError("User login required")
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

    def login(self, username, password):
        if self._token is not None:
            raise ApiError("Log out before starting another session")
        if (not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username)
                or not isinstance(password, str) or not 1 <= len(password) <= 256):
            raise ApiError("Invalid credentials format")
        data = self._request("POST", "/v1/auth/login",
                             payload={"username": username, "password": password},
                             authenticated=False)
        if not isinstance(data, dict):
            raise ApiError("Invalid login response")
        token = data.get("access_token")
        if (not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
                or data.get("token_type") != "bearer"):
            raise ApiError("Invalid login response")
        self._token = token
        try:
            row = self._account(data.get("user"))
            if (row["username"] != username.lower()
                    or self._account(self._request("GET", "/v1/auth/me")) != row):
                raise ApiError("Unverified account")
        except ApiError:
            try:
                self.logout()
            except ApiError:
                pass
            raise
        return row

    @staticmethod
    def _account(row):
        if (not isinstance(row, dict) or row.get("role") != "user"
                or row.get("enabled") is not True
                or not isinstance(row.get("username"), str)
                or not re.fullmatch(r"[a-z0-9_.-]{3,64}", row["username"])):
            raise ApiError("Enabled regular user account required")
        return {"id": identifier(row.get("id")), "username": row["username"]}

    def me(self):
        try:
            return self._account(self._request("GET", "/v1/auth/me"))
        except ApiError:
            self._token = None
            raise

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
        data = self._request("GET", "/v1/servers" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid server inventory")
        rows = [self._server(row) for row in data]
        if (any(not row["enabled"] for row in rows)
                or len({row["id"] for row in rows}) != len(rows)):
            raise ApiError("Invalid authorized catalog")
        return rows, len(data) == 50

    @staticmethod
    def _device(row):
        if (not isinstance(row, dict) or row.get("platform") not in
                ("windows", "android", "linux", "macos", "ios")
                or type(row.get("enabled")) is not bool):
            raise ApiError("Invalid device record")
        return {"id": identifier(row.get("id")), "platform": row["platform"],
                "enabled": row["enabled"]}

    def devices(self, offset=0):
        data = self._request("GET", "/v1/devices" + self._page(offset))
        if not isinstance(data, list) or len(data) > 50:
            raise ApiError("Invalid device inventory")
        rows = [self._device(row) for row in data]
        if len({row["id"] for row in rows}) != len(rows):
            raise ApiError("Duplicate device identifiers")
        return rows, len(data) == 50

    def register_device(self, platform, *, confirmed=False):
        if confirmed is not True or platform not in ("windows", "android"):
            raise ApiError("Explicit supported-device enrollment required")
        data = self._request("POST", "/v1/devices", payload={"platform": platform}, expected=201)
        if not isinstance(data, dict) or data.get("platform") != platform:
            raise ApiError("Unverified enrollment; refresh device list")
        return {"id": identifier(data.get("id")), "platform": platform}


    def request_peer_registration(self, device_id, server_id, public_key, *, confirmed=False):
        """Submit only a public key supplied by a reviewed engine, never its private key.

        A returned add intent is not a provisioned peer or an active tunnel.
        No generation, key import from arbitrary files, or automatic retry.
        """
        if confirmed is not True:
            raise ApiError("Explicit peer registration confirmation required")
        device_id, server_id = identifier(device_id), identifier(server_id)
        if not isinstance(public_key, str) or len(public_key) != 44:
            raise ApiError("Invalid public peer key")
        try:
            raw = base64.b64decode(public_key, validate=True)
        except (ValueError, binascii.Error):
            raise ApiError("Invalid public peer key") from None
        if (len(raw) != 32 or not any(raw)
                or base64.b64encode(raw).decode("ascii") != public_key):
            raise ApiError("Invalid public peer key")
        path = "/v1/devices/" + device_id + "/peers/" + server_id
        row = self._request("POST", path, payload={"public_key": public_key}, expected=202)
        if (not isinstance(row, dict) or row.get("device_id") != device_id
                or row.get("server_id") != server_id or row.get("public_key") != public_key
                or row.get("desired_action") != "add" or row.get("applied") is not False
                or type(row.get("revision")) is not int or row["revision"] != 1):
            raise ApiError("Unverified peer registration; administrator review required")
        return {"id": identifier(row.get("id")), "device_id": device_id,
                "server_id": server_id, "revision": 1, "state": "pending_provisioning"}
