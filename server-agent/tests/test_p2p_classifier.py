import pytest

from wnt_agent.core import AgentError
from wnt_agent.p2p_classifier import Classification, classify_tcp_prefix


HANDSHAKE = b"\x13BitTorrent protocol" + bytes(8) + bytes(range(40))


def test_complete_and_partial_handshake():
    assert len(HANDSHAKE) == 68
    for length in range(68):
        assert classify_tcp_prefix(HANDSHAKE[:length]) is Classification.NEED_MORE
    assert classify_tcp_prefix(HANDSHAKE) is Classification.BITTORRENT


@pytest.mark.parametrize("data", [
    b"GET / HTTP/1.1\r\n", b"\x16\x03\x01", b"SSH-2.0-OpenSSH",
    b"\x00" + HANDSHAKE[:67], b"BitTorrent protocol",
    b"\x13BitTorrent protocoX" + bytes(48),
])
def test_unrelated_or_embedded_signature(data):
    assert classify_tcp_prefix(data) is Classification.UNKNOWN


@pytest.mark.parametrize("data", [None, "BitTorrent protocol", bytearray(HANDSHAKE), HANDSHAKE + b"x"])
def test_input_limits(data):
    with pytest.raises(AgentError):
        classify_tcp_prefix(data)
