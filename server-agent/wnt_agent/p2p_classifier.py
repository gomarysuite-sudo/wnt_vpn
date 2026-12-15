"""Reference classifier for a cleartext BitTorrent TCP handshake.

Input is an ordered, reassembled prefix starting at byte zero of a TCP
application stream. Not a packet parser, nDPI binding or live mark writer.
Unknown traffic must not be labeled BitTorrent. Never retain or log payloads.
"""
from enum import Enum

from .core import AgentError

PREFIX = b"\x13BitTorrent protocol"
HANDSHAKE_SIZE = 68


class Classification(str, Enum):
    NEED_MORE = "need_more"
    UNKNOWN = "unknown"
    BITTORRENT = "bittorrent"


def classify_tcp_prefix(prefix):
    """Recognize only a complete standard peer handshake (BEP 3).

    Do not scan arbitrary offsets or interpret random ports as P2P.
    The caller must bound reassembly, handle retransmission and overlap,
    and keep stream identity separate. UDP and encrypted P2P are unknown.
    """
    if type(prefix) is not bytes or len(prefix) > HANDSHAKE_SIZE:
        raise AgentError("Invalid bounded TCP stream prefix")
    common = min(len(prefix), len(PREFIX))
    if prefix[:common] != PREFIX[:common]:
        return Classification.UNKNOWN
    if len(prefix) < HANDSHAKE_SIZE:
        return Classification.NEED_MORE
    return Classification.BITTORRENT
