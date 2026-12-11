"""Linux kernel laboratory only, not a production probe or connection API."""
import base64
import binascii
from decimal import Decimal, ROUND_CEILING
import json
import os
import re
import subprocess
import time

from .api import ApiError
from .latency_selection import Measurement, _generation
from .protocol_health import ProfileIdentity, ProfileLatency, ProtocolObservation, _validate_profile

IP = "/usr/sbin/ip"
WG = "/usr/bin/wg"
PING = "/usr/bin/ping"
IFACE = "labwg1"
TARGET = "198.51.100.1"
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"}


def _run(*args, expected=(0,), timeout=4):
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout,
                                check=False, env=ENV)
        if result.returncode not in expected or len(result.stdout) > 16384:
            raise ApiError("Isolated WireGuard observation failed")
        return result.returncode, result.stdout.decode("ascii")
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise ApiError("Isolated WireGuard observation failed") from None


def _text(*args):
    return _run(*args)[1].strip()


def _json(*args):
    try:
        return json.loads(_text(*args))
    except ValueError:
        raise ApiError("Invalid laboratory network observation") from None


def _guard():
    if (os.name != "posix" or os.environ.get("WNT_TRAFFIC_LAB") != "1"
            or os.geteuid() != 0):
        raise ApiError("Explicit isolated kernel laboratory required")
    try:
        if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
            raise ApiError("Host network namespace refused")
    except OSError:
        raise ApiError("Cannot verify network namespace") from None
    links = _json(IP, "-j", "link", "show")
    if len(links) != 3 or {row.get("ifname") for row in links} != {"lo", "labunder1", IFACE}:
        raise ApiError("Unexpected laboratory interfaces")
    if _text(IP, "route", "show", "default") or _text(IP, "-6", "route", "show", "default"):
        raise ApiError("Default routes refused")
    route = _json(IP, "-j", "route", "get", TARGET)
    if len(route) != 1 or route[0].get("dev") != IFACE or route[0].get("gateway") is not None:
        raise ApiError("Expected direct laboratory WireGuard route")


def _peer_key(value):
    try:
        if not isinstance(value, str):
            raise ValueError()
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != value:
            raise ValueError()
    except (ValueError, binascii.Error):
        raise ApiError("Invalid expected public peer key") from None
    return value


def _stats(key):
    if _text(WG, "show", IFACE, "peers").split() != [key]:
        raise ApiError("Unexpected laboratory peer")
    if _text(WG, "show", IFACE, "allowed-ips").split() != [key, TARGET + "/32"]:
        raise ApiError("Unexpected laboratory allowed IPs")
    hand = _text(WG, "show", IFACE, "latest-handshakes").split()
    transfer = _text(WG, "show", IFACE, "transfer").split()
    if (len(hand) != 2 or len(transfer) != 3 or hand[0] != key or transfer[0] != key
            or any(not re.fullmatch(r"[0-9]{1,20}", x) for x in hand[1:] + transfer[1:])):
        raise ApiError("Invalid laboratory peer statistics")
    return int(hand[1]), int(transfer[1]), int(transfer[2])


def _sample():
    code, output = _run(PING, "-n", "-I", IFACE, "-c", "1", "-W", "2", TARGET,
                        expected=(0, 1, 2))
    if code != 0:
        return None
    times = re.findall(r"time[=<]([0-9]+(?:\.[0-9]+)?) ms", output)
    if len(times) != 1:
        raise ApiError("Invalid laboratory RTT")
    value = max(1, int(Decimal(times[0]).to_integral_value(rounding=ROUND_CEILING)))
    if value > 3000:
        return None
    return value


def observe(profile, expected_peer, *, network_generation, confirmed=False):
    """Fixed test target; three actual RTTs and fresh expected-peer statistics.

    Caller supplies lab-only profile identity. No credentials, default route,
    arbitrary destination, configuration changes or production observations.
    """
    if confirmed is not True:
        raise ApiError("Laboratory approval required")
    _validate_profile(profile)
    if profile.protocol != "wireguard" or not _generation(network_generation):
        raise ApiError("Invalid laboratory profile")
    key = _peer_key(expected_peer)
    _guard()
    _, before_rx, before_tx = _stats(key)
    samples = tuple(_sample() for _ in range(3))
    _guard()
    handshake, after_rx, after_tx = _stats(key)
    stamp = time.monotonic_ns() // 1_000_000
    successes = sum(value is not None for value in samples)
    age = time.time() - handshake
    verified = (successes >= 2 and handshake > 0 and 0 <= age <= 120
                and after_rx > before_rx and after_tx > before_tx)
    # No stale counters or cached handshake alone can prove this data path.
    state = "data_path_verified" if verified else "probe_failed"
    observation = ProtocolObservation(profile, network_generation, stamp, state)
    latency = ProfileLatency(profile, Measurement(profile.server_id,
        "authenticated_probe", network_generation, stamp, samples))
    return observation, latency
