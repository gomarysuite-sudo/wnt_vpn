"""Pure reference model of the classifier-to-conntrack mark contract.

No kernel access or packet capture. A future backend must perform a masked
atomic mark update, not write a stale full mark from this reference model.
"""
from .core import AgentError
from .p2p_classifier import Classification
from .p2p_plan import P2P_MARK

UINT32_MAX = 0xffffffff


def _validate_mark(mark, reserved_mark):
    if type(mark) is not int or not 0 <= mark <= UINT32_MAX:
        raise AgentError("Invalid conntrack mark")
    if type(reserved_mark) is not int or reserved_mark != P2P_MARK:
        raise AgentError("P2P mark not reserved")


def classify_mark(mark, classification, *, reserved_mark):
    """Latch positive detection for this connection until conntrack expiry.

    An unknown or incomplete observation never clears prior detection.
    Classification remains independent of the administrator's block toggle.
    """
    _validate_mark(mark, reserved_mark)
    if not isinstance(classification, Classification):
        raise AgentError("Invalid classification")
    return mark | P2P_MARK if classification is Classification.BITTORRENT else mark


def should_drop(mark, *, reserved_mark, block_p2p, vpn_interface,
                ingress_interface, egress_interface):
    """Reference decision for the dedicated forward chain, not live evidence."""
    from .core import INTERFACE_RE
    _validate_mark(mark, reserved_mark)
    if type(block_p2p) is not bool:
        raise AgentError("Invalid P2P policy flag")
    for interface in (vpn_interface, ingress_interface, egress_interface):
        if not isinstance(interface, str) or not INTERFACE_RE.fullmatch(interface):
            raise AgentError("Invalid interface")
    return bool(block_p2p and mark & P2P_MARK and
                vpn_interface in (ingress_interface, egress_interface))
