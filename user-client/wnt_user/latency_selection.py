"""Pure recommendation policy: no network probes, routing or connection changes.

The caller supplies current policy-eligible server IDs and local measurements
from a single comparable probe method and network generation. These inputs
are not authentication evidence. A recommendation is not VPN readiness.
"""
from dataclasses import dataclass
from statistics import median

from .api import ApiError, identifier

MAX_NODES = 50
SAMPLE_COUNT = 3
MAX_AGE_MS = 60_000
TIMEOUT_MS = 3_000
METHODS = frozenset({"icmp", "tcp_connect", "authenticated_probe"})


@dataclass(frozen=True)
class Measurement:
    server_id: str
    method: str
    network_generation: str
    completed_at_ms: int
    # None is a timeout or failed probe, never a zero-latency success.
    samples_ms: tuple


@dataclass(frozen=True)
class RankedNode:
    server_id: str
    median_ms: int
    successful_samples: int
    total_samples: int
    method: str


@dataclass(frozen=True)
class Recommendation:
    ranked: tuple
    unavailable: tuple
    unmeasured: tuple

    @property
    def best(self):
        return self.ranked[0].server_id if self.ranked else None


def _generation(value):
    # Opaque local generation, not a network name or location.
    return isinstance(value, str) and 1 <= len(value) <= 64 and value.isascii() and value.isalnum()


def recommend(eligible_ids, measurements, *, method, network_generation, now_ms):
    """Rank fresh comparable results; prefer reliability, then median RTT.

    Eligible IDs must already satisfy current account/device authorization,
    protocol capabilities and the user's routing/security policy. The caller
    must recheck them before connecting. Never select an unmeasured, stale,
    wrong-network, or mostly failing node. Ties are stable by UUID.
    """
    if (not isinstance(eligible_ids, (list, tuple)) or len(eligible_ids) > MAX_NODES
            or not isinstance(measurements, (list, tuple)) or len(measurements) > MAX_NODES
            or not isinstance(method, str) or method not in METHODS
            or not _generation(network_generation)
            or type(now_ms) is not int or now_ms < 0):
        raise ApiError("Invalid latency review context")
    eligible = {identifier(value) for value in eligible_ids}
    if len(eligible) != len(eligible_ids):
        raise ApiError("Duplicate eligible server")
    ranked, unavailable, seen, measured = [], [], set(), set()
    for item in measurements:
        if not isinstance(item, Measurement):
            raise ApiError("Invalid latency measurement")
        key = identifier(item.server_id)
        if key in seen:
            raise ApiError("Duplicate latency measurement")
        seen.add(key)
        if (not isinstance(item.method, str) or item.method not in METHODS
                or not _generation(item.network_generation)
                or type(item.completed_at_ms) is not int or item.completed_at_ms < 0
                or not isinstance(item.samples_ms, tuple) or len(item.samples_ms) != SAMPLE_COUNT
                or any(sample is not None and
                       (type(sample) is not int or not 1 <= sample <= TIMEOUT_MS)
                       for sample in item.samples_ms)):
            raise ApiError("Invalid latency measurement")
        if (key not in eligible or item.method != method
                or item.network_generation != network_generation
                or not 0 <= now_ms - item.completed_at_ms <= MAX_AGE_MS):
            continue
        measured.add(key)
        successful = [sample for sample in item.samples_ms if sample is not None]
        if len(successful) < 2:
            unavailable.append(key)
            continue
        # Round a half millisecond up, keeping comparison integer and stable.
        latency = int(median(successful) + 0.5)
        ranked.append(RankedNode(key, latency, len(successful), SAMPLE_COUNT, method))
    ranked.sort(key=lambda row: (-row.successful_samples, row.median_ms, row.server_id))
    return Recommendation(tuple(ranked), tuple(sorted(unavailable)),
                          tuple(sorted(eligible - measured)))
