import pytest

from wnt_agent.core import AgentError
from wnt_agent.p2p_classifier import Classification, classify_tcp_prefix
from wnt_agent.p2p_mark import classify_mark, should_drop
from wnt_agent.p2p_plan import P2P_MARK


@pytest.mark.parametrize("initial", [0, 1, 0x80000000, 0xbfffffff, 0xffffffff])
def test_mask_preservation_and_latching(initial):
    args = {"reserved_mark": P2P_MARK}
    assert classify_mark(initial, Classification.UNKNOWN, **args) == initial
    assert classify_mark(initial, Classification.NEED_MORE, **args) == initial
    marked = classify_mark(initial, Classification.BITTORRENT, **args)
    assert marked == initial | P2P_MARK
    assert marked & ~P2P_MARK == initial & ~P2P_MARK
    assert classify_mark(marked, Classification.UNKNOWN, **args) == marked


@pytest.mark.parametrize("vpn", ["wg0", "awg0"])
def test_allow_block_allow_and_scope(vpn):
    base = 0x80000001
    handshake = b"\x13BitTorrent protocol" + bytes(48)
    p2p = classify_mark(base, classify_tcp_prefix(handshake), reserved_mark=P2P_MARK)
    http = classify_mark(base, classify_tcp_prefix(b"GET / HTTP/1.1\r\n"), reserved_mark=P2P_MARK)
    for incoming, outgoing in [(vpn, "eth0"), ("eth0", vpn), ("wg1", "eth0")]:
        args = dict(reserved_mark=P2P_MARK, vpn_interface=vpn,
                    ingress_interface=incoming, egress_interface=outgoing)
        assert not should_drop(p2p, block_p2p=False, **args)
        assert should_drop(p2p, block_p2p=True, **args) == (vpn in (incoming, outgoing))
        assert not should_drop(http, block_p2p=True, **args)
        assert not should_drop(p2p, block_p2p=False, **args)
        assert should_drop(p2p, block_p2p=True, **args) == (vpn in (incoming, outgoing))


@pytest.mark.parametrize("mark", [-1, 2**32, True, "0"])
def test_invalid_mark(mark):
    with pytest.raises(AgentError):
        classify_mark(mark, Classification.BITTORRENT, reserved_mark=P2P_MARK)


def test_invalid_reservation_and_classification():
    with pytest.raises(AgentError):
        classify_mark(0, Classification.BITTORRENT, reserved_mark=1)
    with pytest.raises(AgentError):
        classify_mark(0, "bittorrent", reserved_mark=P2P_MARK)
