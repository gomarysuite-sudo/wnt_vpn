"""Offline nftables candidate for locally classified forwarded VPN traffic.

No command execution, classifier installation, firewall ownership discovery,
signed policy delivery, or assertion of live enforcement.
"""
from dataclasses import dataclass
import hashlib

from .core import AgentError, LocalInterface, ALLOWED_TOOLS, INTERFACE_RE, _uuid

# Reserved candidate bit, not a deployed allocation. A local operator must
# explicitly reserve it against other firewall/conntrack mark consumers.
P2P_MARK = 0x40000000


@dataclass(frozen=True)
class FirewallPlan:
    server_id: str
    revision: int
    block_p2p: bool
    table: str
    candidate: str
    sha256: str


def render_plan(server_id, revision, block_p2p, local_policy, *,
                reserved_mark, classifier_ready):
    """Render a NEW dedicated table, never flush or modify another table.

    The classifier must mark recognized P2P before the forward hook priority
    -5, for both directions and address families, including existing flows.
    Local readiness is a prerequisite, NOT authenticated enforcement evidence.
    An allow candidate contains an empty chain; replacing an existing owned
    table atomically is the responsibility of a future guarded installer.
    """
    _uuid(server_id)
    if type(revision) is not int or not 0 <= revision <= 2147483647:
        raise AgentError("Invalid P2P policy revision")
    if type(block_p2p) is not bool or type(classifier_ready) is not bool:
        raise AgentError("Invalid P2P policy flags")
    if type(reserved_mark) is not int or reserved_mark != P2P_MARK:
        raise AgentError("P2P classifier mark is not reserved")
    if not isinstance(local_policy, dict):
        raise AgentError("Invalid local interface policy")
    local = local_policy.get(server_id)
    if (not isinstance(local, LocalInterface) or local.tool not in ALLOWED_TOOLS
            or not isinstance(local.interface, str)
            or not INTERFACE_RE.fullmatch(local.interface)):
        raise AgentError("Server not mapped to an allowed VPN interface")
    if any(key != server_id and isinstance(other, LocalInterface)
           and other.interface == local.interface for key, other in local_policy.items()):
        raise AgentError("Ambiguous shared VPN interface")
    if block_p2p and not classifier_ready:
        raise AgentError("P2P classifier is not ready")
    table = "wnt_p2p_" + server_id.replace("-", "")
    lines = [f"table inet {table} {{", "    chain forward {",
             "        type filter hook forward priority -5; policy accept;"]
    if block_p2p:
        for direction in ("iifname", "oifname"):
            lines.append(f'        {direction} "{local.interface}" '
                         f'ct mark & 0x{P2P_MARK:08x} == 0x{P2P_MARK:08x} counter drop')
    lines.extend(["    }", "}", ""])
    candidate = "\n".join(lines)
    return FirewallPlan(server_id, revision, block_p2p, table, candidate,
                        hashlib.sha256(candidate.encode("ascii")).hexdigest())
