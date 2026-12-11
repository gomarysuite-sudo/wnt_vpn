"""Local review of planned self-hosted protocol bundles, never an installer.

Profiles are whole candidate configurations, not freely combinable flags.
No profile is approved for VPS execution yet. A review is not a trusted
host inventory, installation permit or proof of engine compatibility.
"""
from dataclasses import dataclass
from types import MappingProxyType

from .api import ApiError

MAX_INITIAL_PROFILES = 3
# Provisional conservative admission budgets, NOT measured engine minima.
HOST_RESERVE_MIB = 512
DISK_RESERVE_MIB = 2048
PROFILE_RAM_MIB = 256
PROFILE_DISK_MIB = 1024


@dataclass(frozen=True)
class Profile:
    id: str
    label: str
    family: str
    listeners: tuple
    # Public listener hints only; internal services still need bundle review.
    evidence: str = "candidate"


PROFILES = (
    Profile("amneziawg", "AmneziaWG", "amneziawg", (("udp", 51821),)),
    Profile("vless-vision-reality", "VLESS RAW / REALITY / Vision", "vless", (("tcp", 443),)),
    Profile("wireguard", "WireGuard", "wireguard", (("udp", 51820),), "container_lab"),
    Profile("vless-vision-tls", "VLESS RAW / TLS / Vision", "vless", (("tcp", 443),)),
    Profile("vless-xhttp-reality", "VLESS XHTTP / REALITY", "vless", (("tcp", 443),)),
    Profile("vless-xhttp-tls", "VLESS XHTTP / TLS", "vless", (("tcp", 443),)),
    Profile("vless-wss", "VLESS WebSocket / TLS", "vless", (("tcp", 443),)),
    Profile("vless-grpc-tls", "VLESS gRPC / TLS", "vless", (("tcp", 443),)),
    Profile("vless-grpc-reality", "VLESS gRPC / REALITY (candidate)", "vless", (("tcp", 443),)),
    Profile("openvpn-udp", "OpenVPN UDP", "openvpn", (("udp", 1194),)),
    Profile("openvpn-tcp", "OpenVPN TCP", "openvpn", (("tcp", 1194),)),
    Profile("openvpn-cloak", "OpenVPN + Cloak", "openvpn", (("tcp", 443),)),
    Profile("openvpn-shadowsocks", "OpenVPN + Shadowsocks (candidate)", "openvpn", (("tcp", 8388),)),
    Profile("ikev2", "IKEv2", "ikev2", (("udp", 500), ("udp", 4500))),
    Profile("ssh-tcp", "User SSH TCP", "user-ssh", (("tcp", 2222),)),
    Profile("ssh-tls", "User SSH TLS", "user-ssh", (("tcp", 443),)),
    Profile("ssh-wss", "User SSH WSS", "user-ssh", (("tcp", 443),)),
    Profile("ssh-http2", "User SSH HTTP/2 TLS", "user-ssh", (("tcp", 443),)),
    Profile("ssh-quic", "User SSH QUIC (experimental)", "user-ssh", (("udp", 443),)),
    Profile("hysteria2", "Hysteria2", "hysteria2", (("udp", 443),)),
    Profile("tuic", "TUIC", "tuic", (("udp", 443),)),
    Profile("trojan-tls", "Trojan TLS", "trojan", (("tcp", 443),)),
    Profile("shadowsocks", "Shadowsocks", "shadowsocks", (("tcp", 8388), ("udp", 8388))),
    Profile("anytls", "AnyTLS", "anytls", (("tcp", 443),)),
)
CATALOG = MappingProxyType({p.id: p for p in PROFILES})
RECOMMENDED = ("amneziawg", "vless-vision-reality", "wireguard")


@dataclass(frozen=True)
class HostFacts:
    """Review inputs, not an authenticated or necessarily complete host scan.

    Existing listeners must conservatively cover all local IPv4/IPv6 binds,
    Docker publishes, and other reserved ports before execution is allowed.
    """
    available_ram_mib: int
    available_disk_mib: int
    cpu_count: int
    occupied: frozenset


@dataclass(frozen=True)
class PlanReview:
    # Each tuple is (profile ID, concrete public listener tuple).
    bindings: tuple
    errors: tuple
    pending: tuple
    ram_budget_mib: int
    disk_budget_mib: int
    min_cpus: int

    @property
    def valid(self):
        return not self.errors

    @property
    def installable(self):
        return self.valid and not self.pending

    def require_installable(self):
        if not self.installable:
            raise ApiError("Deployment blocked: invalid plan or unfinished verification")
        return self.bindings


def default_selection(profile_ids=RECOMMENDED):
    """Return fresh request data; an IKEv2 selection reserves both fixed ports."""
    return [{"profile": key, "port": CATALOG[key].listeners[0][1]} for key in profile_ids]


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _valid_host(host):
    return (
        isinstance(host, HostFacts)
        and all(type(x) is int and 0 <= x <= 2**40
                for x in (host.available_ram_mib, host.available_disk_mib, host.cpu_count))
        and host.cpu_count > 0
        and isinstance(host.occupied, frozenset)
        and all(isinstance(item, tuple) and len(item) == 2
                and item[0] in ("tcp", "udp") and _port(item[1])
                for item in host.occupied)
    )


def review_plan(selection, *, ssh_port=22, host=None):
    """Recompute a deterministic review from untrusted selections.

    Ports are reserved per transport across the entire VPS, not per container.
    No implicit port reassignment, sharing/reverse proxy, or security downgrade.
    Early rollout allows only one profile per family and at most three profiles
    per node. These are WNT safety limits, not inherent protocol limitations.
    """
    errors = []
    pending = []
    bindings = []
    used = {}
    seen = set()
    families = {}
    if _port(ssh_port):
        used[("tcp", ssh_port)] = "administrative SSH"
    else:
        errors.append("Invalid administrative SSH port")
    if not isinstance(selection, list) or not 1 <= len(selection) <= len(PROFILES):
        errors.append("Select at least one valid protocol profile")
        selection = []
    if len(selection) > MAX_INITIAL_PROFILES:
        errors.append("Initial rollout allows at most three profiles per VPS")
    if host is not None and not _valid_host(host):
        errors.append("Invalid VPS resource/port inventory")
        host = None
    for row in selection:
        if (not isinstance(row, dict) or set(row) != {"profile", "port"}
                or not isinstance(row["profile"], str) or row["profile"] not in CATALOG
                or not _port(row["port"])):
            errors.append("Invalid or unknown protocol profile/port")
            continue
        profile = CATALOG[row["profile"]]
        if profile.id in seen:
            errors.append("Duplicate profile: " + profile.label)
            continue
        seen.add(profile.id)
        if profile.family in families:
            errors.append("Choose one variant: " + families[profile.family] + " / " + profile.label)
        else:
            families[profile.family] = profile.label
        first = profile.listeners[0][1]
        if any(port != first for _, port in profile.listeners):
            if row["port"] != first:
                errors.append("Fixed port set required: " + profile.label)
            listeners = profile.listeners
        else:
            listeners = tuple((transport, row["port"]) for transport, _ in profile.listeners)
        for transport, port in listeners:
            binding = (transport, port)
            if binding in used:
                errors.append(f"{port}/{transport.upper()} conflict: {used[binding]} / {profile.label}")
            else:
                used[binding] = profile.label
            if host is not None and binding in host.occupied:
                errors.append(f"{port}/{transport.upper()} already occupied on VPS: {profile.label}")
        bindings.append((profile.id, listeners))
        # Never turn a candidate or a disposable Docker lab into release approval.
        pending.append(profile.label + ": reviewed VPS installation bundle and health tests required")
    ram = HOST_RESERVE_MIB + PROFILE_RAM_MIB * len(bindings)
    disk = DISK_RESERVE_MIB + PROFILE_DISK_MIB * len(bindings)
    cpus = max(1, (len(bindings) + 1) // 2)
    if host is None:
        pending.append("Live VPS resource and listener inventory required")
    else:
        if host.available_ram_mib < ram:
            errors.append(f"Available RAM below provisional budget: {ram} MiB required")
        if host.available_disk_mib < disk:
            errors.append(f"Available disk below provisional budget: {disk} MiB required")
        if host.cpu_count < cpus:
            errors.append(f"CPU count below provisional budget: {cpus} required")
    # No bypass through UI or an empty profile list. Future execution must
    # refresh trusted host facts under a deployment lock and verify pinned
    # artifacts; today no production executor exists.
    pending.append("Automatic VPS installer and atomic execution gate not implemented")
    return PlanReview(tuple(bindings), tuple(errors), tuple(pending), ram, disk, cpus)
