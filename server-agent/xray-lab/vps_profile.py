"""Fixed documentation-range deployment fixture; not a production profile."""
import base64
import ipaddress
import re
from uuid import UUID

BRIDGE = "192.0.2.8/29"
GATEWAY = "192.0.2.9"
SERVER = "192.0.2.10"
PUBLISH_HOST = "127.0.0.1"
PUBLISH_PORT = 443
CONTAINER_PORT = 18443
SOCKS_PORT = 18080
COVER_PORT = 19443
SINK_PORT = 19090
SERVER_NAME = "wnt-lab.invalid"


def key(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ValueError("Invalid fixture key")
    data = base64.urlsafe_b64decode(value + "=")
    if (len(data) != 32 or not any(data)
            or base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") != value):
        raise ValueError("Invalid fixture key")


def profile(private, public, short_id, account, *, block_p2p=False):
    """No caller-supplied host, port, transport, outbound or route."""
    if type(block_p2p) is not bool:
        raise ValueError("Invalid P2P policy")
    key(private)
    key(public)
    if private == public:
        raise ValueError("Duplicate fixture keys")
    if type(short_id) is not str or not re.fullmatch(r"[a-f0-9]{16}", short_id):
        raise ValueError("Invalid fixture short ID")
    if type(account) is not str or str(UUID(account)) != account or UUID(account).version != 4:
        raise ValueError("Invalid fixture account")
    peer = {"id": account, "flow": "xtls-rprx-vision"}
    server = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": SERVER, "port": CONTAINER_PORT, "protocol": "vless",
            "settings": {"clients": [peer.copy()], "decryption": "none"},
            "streamSettings": {
                "network": "raw", "security": "reality",
                "realitySettings": {"show": False, "dest": f"{GATEWAY}:{COVER_PORT}",
                    "serverNames": [SERVER_NAME], "privateKey": private,
                    "shortIds": [short_id]},
            },
        }],
        # Explicit default deny; only the private synthetic HTTP sink.
        # The cover target is separate from application forwarding.
        "outbounds": [
            {"protocol": "blackhole", "tag": "deny"},
            {"protocol": "freedom", "tag": "sink", "settings": {"finalRules": [
                {"action": "allow", "network": "tcp", "ip": [GATEWAY + "/32"],
                 "port": str(SINK_PORT)},
                {"action": "block"},
            ]}},
        ],
        "routing": {"rules": [{"type": "field", "network": "tcp",
                                "ip": [GATEWAY + "/32"], "port": str(SINK_PORT),
                                "outboundTag": "sink"}]},
    }
    if block_p2p:
        # Sniff for classification only; do not rewrite the destination.
        server["inbounds"][0]["sniffing"] = {
            "enabled": True, "destOverride": ["http", "tls"], "routeOnly": True,
        }
        server["routing"]["rules"].insert(0, {
            "type": "field", "protocol": ["bittorrent"], "outboundTag": "deny",
        })
    client = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": PUBLISH_HOST, "port": SOCKS_PORT, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{
            "protocol": "vless", "settings": {"vnext": [{
                "address": PUBLISH_HOST, "port": PUBLISH_PORT,
                "users": [{**peer, "encryption": "none"}],
            }]},
            "streamSettings": {"network": "raw", "security": "reality",
                "realitySettings": {"fingerprint": "chrome", "serverName": SERVER_NAME,
                                    "publicKey": public, "shortId": short_id, "spiderX": "/"}},
        }],
    }
    return server, client


def overlap(existing):
    """Strict overlap review of enumerated routes and IPAM CIDRs."""
    bridge = ipaddress.ip_network(BRIDGE)
    for value in existing:
        if value == "default":
            continue
        if type(value) is not str or "%" in value:
            raise ValueError("Invalid inventory CIDR")
        network = ipaddress.ip_network(value, strict=False)
        if network.version == bridge.version and network.overlaps(bridge):
            return True
    return False
