"""User-reviewed structured diagnostic reports; no collection or auto-upload.

Only trusted engine-supplied diagnostic events are accepted. This module
does not measure a tunnel or generate synthetic failure observations.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re

from .api import ApiError, identifier


PROTOCOLS = ("amneziawg", "wireguard", "vless", "openvpn",
             "openvpn-cloak", "openvpn-shadowsocks", "ikev2")
ENGINES = ("amnezia", "sing-box", "xray")
NETWORKS = ("wifi", "ethernet", "mobile", "unknown")
CODES = tuple("WNT-%d" % n for n in range(1001, 1013))
FIELDS = {"device_id", "server_id", "app_version", "engine_version",
          "engine", "protocol", "network", "events"}


def _version(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 32
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,4}(?:[-+][A-Za-z0-9.-]{1,16})?", value)):
        raise ApiError("Invalid diagnostic version")
    return value


def _validate(data):
    if not isinstance(data, dict) or set(data) != FIELDS:
        raise ApiError("Unexpected diagnostic fields")
    row = {"device_id": identifier(data["device_id"]),
           "server_id": None if data["server_id"] is None else identifier(data["server_id"]),
           "app_version": _version(data["app_version"]),
           "engine_version": _version(data["engine_version"])}
    for name, allowed in (("engine", ENGINES), ("protocol", PROTOCOLS),
                          ("network", NETWORKS)):
        if data[name] not in allowed:
            raise ApiError("Invalid diagnostic classification")
        row[name] = data[name]
    events = data["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= 100:
        raise ApiError("Invalid diagnostic event count")
    row["events"] = []
    for event in events:
        if (not isinstance(event, dict) or set(event) != {"code", "elapsed_ms"}
                or event["code"] not in CODES or type(event["elapsed_ms"]) is not int
                or not 0 <= event["elapsed_ms"] <= 3600000):
            raise ApiError("Unexpected diagnostic event")
        row["events"].append({"code": event["code"], "elapsed_ms": event["elapsed_ms"]})
    return row


@dataclass(frozen=True)
class DiagnosticPreview:
    """Immutable snapshot, not an authorization token."""
    account_id: str
    controller_id: str
    body: str
    sha256: str


def prepare_preview(api, data):
    """Build the exact JSON preview locally; no upload or filesystem writes."""
    row = _validate(data)
    row["consent"] = True
    body = json.dumps(row, sort_keys=True, indent=2, ensure_ascii=True)
    return DiagnosticPreview(identifier(api.me()["id"]), api.controller_identity(),
                             body, hashlib.sha256(body.encode("ascii")).hexdigest())


def submit_preview(api, preview, *, reviewed_sha256, confirmed=False,
                   allow_direct_transport=False):
    """Explicit approval of exact snapshot and possible outside-tunnel transport."""
    if confirmed is not True or allow_direct_transport is not True:
        raise ApiError("Explicit report and direct transport approval required")
    if (not isinstance(preview, DiagnosticPreview) or not isinstance(preview.body, str)
            or len(preview.body) > 32768 or not isinstance(reviewed_sha256, str)
            or not isinstance(preview.sha256, str)):
        raise ApiError("Invalid diagnostic preview")
    try:
        digest = hashlib.sha256(preview.body.encode("ascii")).hexdigest()
        if not hmac.compare_digest(digest, preview.sha256) or not hmac.compare_digest(
                digest, reviewed_sha256):
            raise ApiError("Diagnostic preview changed")
        row = json.loads(preview.body)
    except (ValueError, UnicodeError, TypeError):
        raise ApiError("Invalid diagnostic preview") from None
    if not isinstance(row, dict) or row.pop("consent", None) is not True:
        raise ApiError("Invalid diagnostic consent")
    payload = _validate(row)
    if api.controller_identity() != preview.controller_id or api.me()["id"] != preview.account_id:
        raise ApiError("Diagnostic account or controller changed")
    payload["consent"] = True
    response = api._request("POST", "/v1/diagnostics", payload=payload, expected=201)
    if (not isinstance(response, dict) or response.get("status") != "new"
            or type(response.get("created_at")) is not int
            or not 0 <= response["created_at"] <= 253402300799):
        raise ApiError("Unverified diagnostic submission; do not retry automatically")
    return {"id": identifier(response.get("id")), "status": "new",
            "created_at": response["created_at"]}
