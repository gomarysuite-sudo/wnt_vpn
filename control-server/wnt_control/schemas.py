from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, field_validator

Username = Annotated[str, StringConstraints(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")]
Version = Annotated[str, StringConstraints(min_length=1, max_length=32, pattern=r"^[0-9]+(?:\.[0-9]+){0,4}(?:[-+][A-Za-z0-9.-]{1,16})?$")]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

class Login(StrictModel):
    username: Username
    password: SecretStr
    totp_code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")] | None = None

    @field_validator("password")
    @classmethod
    def bounded_password(cls, value):
        if not 1 <= len(value.get_secret_value()) <= 256:
            raise ValueError("Invalid password")
        return value

class CreateUser(Login):
    @field_validator("totp_code")
    @classmethod
    def no_totp_for_create(cls, value):
        if value is not None:
            raise ValueError("Invalid user creation request")
        return value

    @field_validator("password")
    @classmethod
    def strong_password(cls, value):
        if len(value.get_secret_value()) < 12:
            raise ValueError("Password must contain at least 12 characters")
        return value

class SetEnabled(StrictModel):
    enabled: bool

class P2PPolicyInput(StrictModel):
    block_p2p: bool = Field(strict=True)
    expected_revision: int = Field(strict=True, ge=0, le=2147483646)

class Protocol(StrEnum):
    awg = "amneziawg"
    wg = "wireguard"
    xray = "vless"
    openvpn = "openvpn"
    cloak = "openvpn-cloak"
    shadowsocks = "openvpn-shadowsocks"
    ikev2 = "ikev2"

class Engine(StrEnum):
    amnezia = "amnezia"
    singbox = "sing-box"
    xray = "xray"

class Platform(StrEnum):
    windows = "windows"
    android = "android"
    linux = "linux"
    macos = "macos"
    ios = "ios"

class Network(StrEnum):
    wifi = "wifi"
    ethernet = "ethernet"
    mobile = "mobile"
    unknown = "unknown"

class ServerInput(StrictModel):
    name: Label
    region: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    endpoint: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: int = Field(ge=1, le=65535)
    protocol: Protocol

    @field_validator("endpoint")
    @classmethod
    def validate_host(cls, value):
        import ipaddress
        import re
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
        value = value.lower().rstrip(".")
        if not value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")):
            raise ValueError("Expected IP address or DNS hostname")
        return value

class DeviceInput(StrictModel):
    platform: Platform

class PeerRegistration(StrictModel):
    # This is public X25519/WireGuard key material. No device private key is uploaded.
    public_key: str = Field(min_length=44, max_length=44)

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value):
        import base64
        import binascii
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("Invalid public key") from None
        if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != value:
            raise ValueError("Invalid public key")
        if not any(decoded):
            raise ValueError("Invalid public key")
        return value

class ErrorCode(StrEnum):
    dns = "WNT-1001"
    ipv6 = "WNT-1002"
    tls = "WNT-1003"
    tun = "WNT-1004"
    unreachable = "WNT-1005"
    engine = "WNT-1006"
    mtu = "WNT-1007"
    cascade = "WNT-1008"
    route = "WNT-1009"
    auth = "WNT-1010"
    killswitch = "WNT-1011"
    split = "WNT-1012"

class DiagnosticEvent(StrictModel):
    code: ErrorCode
    elapsed_ms: int = Field(ge=0, le=3600000)

class ReportInput(StrictModel):
    consent: Literal[True]
    device_id: UUID
    server_id: UUID | None = None
    app_version: Version
    engine_version: Version
    engine: Engine
    protocol: Protocol
    network: Network
    events: list[DiagnosticEvent] = Field(min_length=1, max_length=100)

class ReportStatus(StrEnum):
    new = "new"
    investigating = "investigating"
    resolved = "resolved"

class StatusInput(StrictModel):
    status: ReportStatus
