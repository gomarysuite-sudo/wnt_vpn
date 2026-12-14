import base64
import importlib.util
from pathlib import Path
from uuid import uuid4

import pytest

source = Path(__file__).resolve().parents[1] / "xray-lab" / "vps_profile.py"
spec = importlib.util.spec_from_file_location("xray_vps_profile", source)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def encoded(value):
    return base64.urlsafe_b64encode(bytes([value]) * 32).decode("ascii").rstrip("=")


def test_fixed_vps_pair():
    server, client = lab.profile(encoded(1), encoded(2), "0123456789abcdef", str(uuid4()))
    inbound = server["inbounds"][0]
    assert (inbound["listen"], inbound["port"]) == ("192.0.2.10", 18443)
    stream = inbound["streamSettings"]
    assert stream["network"] == "raw" and stream["security"] == "reality"
    assert stream["realitySettings"]["dest"] == "192.0.2.9:19443"
    assert inbound["settings"]["clients"][0]["flow"] == "xtls-rprx-vision"
    assert server["outbounds"][0] == {"protocol": "blackhole", "tag": "deny"}
    assert server["routing"]["rules"] == [{"type": "field", "network": "tcp",
        "ip": ["192.0.2.9/32"], "port": "19090", "outboundTag": "sink"}]
    assert server["outbounds"][1]["settings"]["finalRules"][-1] == {"action": "block"}
    assert len(client["outbounds"]) == 1
    peer = client["outbounds"][0]["settings"]["vnext"][0]
    assert (peer["address"], peer["port"]) == ("127.0.0.1", 443)
    assert peer["users"][0]["flow"] == "xtls-rprx-vision"
    assert client["inbounds"][0]["listen"] == "127.0.0.1"


def test_invalid_keys_and_id_rejected():
    good = encoded(1)
    account = str(uuid4())
    for bad in ("", encoded(0), good + "=", good[:-1] + "!", good[:-1] + "B"):
        with pytest.raises(ValueError):
            lab.profile(bad, encoded(2), "0123456789abcdef", account)
    with pytest.raises(ValueError):
        lab.profile(good, good, "0123456789abcdef", account)
    with pytest.raises(ValueError):
        lab.profile(good, encoded(2), "not-hex", account)
    with pytest.raises(ValueError):
        lab.profile(good, encoded(2), "0123456789abcdef", "not-a-uuid")


def test_bridge_overlap():
    assert not lab.overlap(["default", "192.0.2.0/29", "198.51.100.0/30", "::1/128"])
    assert lab.overlap(["192.0.2.0/24"])
    assert lab.overlap(["192.0.2.9/32"])
    assert lab.overlap(["192.0.2.8/29"])
    with pytest.raises(ValueError):
        lab.overlap(["not-a-cidr"])


def test_p2p_policy_preserves_original_routing_and_client():
    args = (encoded(1), encoded(2), "0123456789abcdef", str(uuid4()))
    original, client = lab.profile(*args)
    allowed, allowed_client = lab.profile(*args, block_p2p=False)
    blocked, blocked_client = lab.profile(*args, block_p2p=True)
    assert allowed == original
    assert client == allowed_client == blocked_client
    assert blocked["routing"]["rules"][0] == {
        "type": "field", "protocol": ["bittorrent"], "outboundTag": "deny"}
    assert blocked["routing"]["rules"][1:] == original["routing"]["rules"]
    assert blocked["outbounds"] == original["outbounds"]
    assert blocked["inbounds"][0]["sniffing"]["routeOnly"] is True
    assert "sniffing" not in original["inbounds"][0]
    for invalid in ("true", 1, None):
        with pytest.raises(ValueError):
            lab.profile(*args, block_p2p=invalid)
