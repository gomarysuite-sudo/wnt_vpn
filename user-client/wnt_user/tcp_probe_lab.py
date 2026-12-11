"""Disposable loopback reachability lab. No production endpoints or VPN bypass.

A successful TCP connect measures transport reachability only. The adapter
does not send application bytes, credentials, DNS queries or engine traffic.
"""
import os
import socket
import time
from dataclasses import dataclass
from threading import Event

from .api import ApiError, identifier
from .latency_selection import Measurement, SAMPLE_COUNT, _generation, recommend

MAX_TARGETS = 4
SAMPLE_TIMEOUT_SECONDS = 1.0
BATCH_TIMEOUT_SECONDS = 12.0


@dataclass(frozen=True)
class LabEndpoint:
    server_id: str
    address: str
    port: int


@dataclass(frozen=True)
class LabResult:
    measurements: tuple
    recommendation: object


def _clock_ms():
    return time.monotonic_ns() // 1_000_000


def _measure(endpoint, timeout):
    family = socket.AF_INET if endpoint.address == "127.0.0.1" else socket.AF_INET6
    started = time.monotonic_ns()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect((endpoint.address, endpoint.port))
    except OSError:
        return None
    elapsed = max(1, (time.monotonic_ns() - started + 999_999) // 1_000_000)
    if elapsed > timeout * 1000:
        return None
    return elapsed


def run_lab(endpoints, *, network_generation, confirmed=False, cancel=None):
    """Probe only exact literal loopback endpoints; serial and bounded.

    Cancellation discards the batch; an in-flight socket may take up to
    one second to return. No retries beyond the three planned samples.
    The returned recommendation is a reachability hint, not protocol health.
    """
    if os.environ.get("WNT_LATENCY_LAB") != "1" or confirmed is not True:
        raise ApiError("Explicit local latency laboratory approval required")
    if (not isinstance(endpoints, (tuple, list))
            or not 1 <= len(endpoints) <= MAX_TARGETS
            or not _generation(network_generation)
            or (cancel is not None and not isinstance(cancel, Event))):
        raise ApiError("Invalid local latency laboratory context")
    ids = set()
    targets = set()
    # Validate the entire batch before opening any sockets.
    for endpoint in endpoints:
        if (not isinstance(endpoint, LabEndpoint)
                or endpoint.address not in ("127.0.0.1", "::1")
                or type(endpoint.port) is not int or not 1 <= endpoint.port <= 65535):
            raise ApiError("Only literal loopback TCP endpoints are permitted")
        key = identifier(endpoint.server_id)
        target = (endpoint.address, endpoint.port)
        if key in ids or target in targets:
            raise ApiError("Duplicate local endpoint")
        ids.add(key)
        targets.add(target)
    deadline = time.monotonic() + BATCH_TIMEOUT_SECONDS
    rows = []
    for endpoint in endpoints:
        samples = []
        for _ in range(SAMPLE_COUNT):
            if cancel is not None and cancel.is_set():
                raise ApiError("Local latency measurement cancelled")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiError("Local latency batch deadline exceeded")
            samples.append(_measure(endpoint, min(remaining, SAMPLE_TIMEOUT_SECONDS)))
        rows.append(Measurement(endpoint.server_id, "tcp_connect",
                                network_generation, _clock_ms(), tuple(samples)))
    if cancel is not None and cancel.is_set():
        raise ApiError("Local latency measurement cancelled")
    if time.monotonic() > deadline:
        raise ApiError("Local latency batch deadline exceeded")
    ranking = recommend([endpoint.server_id for endpoint in endpoints], rows,
                        method="tcp_connect", network_generation=network_generation,
                        now_ms=_clock_ms())
    return LabResult(tuple(rows), ranking)
