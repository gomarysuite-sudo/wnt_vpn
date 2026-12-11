"""Protocol-health review only; never probes, authenticates or changes routes.

Future reviewed engine adapters must derive observations from real protocol
and routed-data checks. These Python objects are not signed evidence and
cannot establish that a VPN is working by themselves.
"""
from dataclasses import dataclass

from .api import ApiError, identifier
from .latency_selection import MAX_NODES, MAX_AGE_MS, Measurement, Recommendation, _generation, recommend

PROTOCOLS = frozenset({"wireguard", "amneziawg", "vless", "openvpn",
                       "openvpn-cloak", "openvpn-shadowsocks", "ikev2"})
STATES = frozenset({"transport_reachable", "handshake_verified",
                    "data_path_verified", "probe_failed", "policy_blocked",
                    "unsupported"})


@dataclass(frozen=True)
class ProfileIdentity:
    server_id: str
    protocol: str
    # Must identify an independently verified, immutable profile version
    # binding endpoint/port, transport, engine, identity and routing policy.
    profile_version_id: str


@dataclass(frozen=True)
class ProtocolObservation:
    profile: ProfileIdentity
    network_generation: str
    completed_at_ms: int
    state: str


@dataclass(frozen=True)
class ProfileLatency:
    profile: ProfileIdentity
    measurement: Measurement


@dataclass(frozen=True)
class ProtocolReview:
    # Rows retain profile identity, not only the node's geographical location.
    statuses: tuple
    recommendation: Recommendation


def _validate_profile(profile):
    if (not isinstance(profile, ProfileIdentity)
            or not isinstance(profile.protocol, str)
            or profile.protocol not in PROTOCOLS):
        raise ApiError("Invalid protocol profile")
    identifier(profile.server_id)
    identifier(profile.profile_version_id)
    return profile


def review_protocols(eligible_profiles, observations, measurements, *,
                     method, network_generation, now_ms):
    """Filter latency ranking using fresh exact-profile data-path observations.

    The caller must pass only currently authorized, policy-compatible profiles
    from the same account/device session and invalidate evidence at logout,
    profile change or network change. This initial catalog permits one active
    profile version per server ID. No inferred success from ICMP, TCP port
    reachability or handshake alone. No automatic fallback or VPN activation.
    """
    if (not isinstance(eligible_profiles, (list, tuple))
            or len(eligible_profiles) > MAX_NODES
            or not isinstance(observations, (list, tuple))
            or len(observations) > MAX_NODES
            or not isinstance(measurements, (list, tuple))
            or len(measurements) > MAX_NODES
            or not _generation(network_generation)
            or type(now_ms) is not int or now_ms < 0):
        raise ApiError("Invalid protocol review context")
    profiles = {}
    for value in eligible_profiles:
        profile = _validate_profile(value)
        if profile.server_id in profiles:
            raise ApiError("Ambiguous active protocol profile")
        profiles[profile.server_id] = profile
    statuses = {key: "not_checked" for key in profiles}
    seen = set()
    for observation in observations:
        if not isinstance(observation, ProtocolObservation):
            raise ApiError("Invalid protocol observation")
        profile = _validate_profile(observation.profile)
        if (profile in seen or not isinstance(observation.state, str)
                or observation.state not in STATES
                or not _generation(observation.network_generation)
                or type(observation.completed_at_ms) is not int
                or observation.completed_at_ms < 0):
            raise ApiError("Invalid or duplicate protocol observation")
        seen.add(profile)
        if profiles.get(profile.server_id) != profile:
            continue
        if observation.network_generation != network_generation:
            continue
        if not 0 <= now_ms - observation.completed_at_ms <= MAX_AGE_MS:
            statuses[profile.server_id] = "stale"
            continue
        statuses[profile.server_id] = observation.state
    verified = [key for key, state in statuses.items()
                if state == "data_path_verified"]
    # Latency is a separate ranking signal, never proof of protocol health.
    # Require the caller to choose a comparable authenticated-probe method
    # for the verified ranking; the ordinary reachability ranking is separate.
    if method != "authenticated_probe":
        raise ApiError("Verified protocol ranking requires authenticated probe samples")
    bound_samples = []
    latency_seen = set()
    for item in measurements:
        if not isinstance(item, ProfileLatency) or not isinstance(item.measurement, Measurement):
            raise ApiError("Invalid profile latency")
        profile = _validate_profile(item.profile)
        if profile in latency_seen or item.measurement.server_id != profile.server_id:
            raise ApiError("Invalid or duplicate profile latency")
        latency_seen.add(profile)
        if profiles.get(profile.server_id) == profile:
            bound_samples.append(item.measurement)
    ranking = recommend(verified, bound_samples, method=method,
                        network_generation=network_generation, now_ms=now_ms)
    return ProtocolReview(tuple((profiles[key], statuses[key])
                                for key in sorted(profiles)), ranking)
