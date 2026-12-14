"""Configuration acceptance only; never start a proxy or contact a remote host."""
import copy
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from uuid import uuid4

VERSION = "26.10.31"
HOST = "127.0.0.1"
SERVER_PORT = 18443
SOCKS_PORT = 18080
TARGET_PORT = 19443
SERVER_NAME = "wnt-lab.invalid"
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"}


def command(args, timeout=20):
    result = subprocess.run(args, capture_output=True, timeout=timeout,
                            env=ENV, check=False)
    if len(result.stdout) + len(result.stderr) > 65536:
        raise RuntimeError("Unexpected core output size")
    return result


def require_isolated():
    if (os.environ.get("WNT_XRAY_CONFIG_LAB") != "1"
            or os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() == 0):
        raise RuntimeError("Explicit disposable Linux CI namespace required")
    host_inode = os.environ.get("WNT_HOST_NETNS", "")
    if (not host_inode.isascii() or not host_inode.isdecimal()
            or os.stat("/proc/self/ns/net").st_ino == int(host_inode)):
        raise RuntimeError("Refusing host network namespace")
    links = command(["/usr/sbin/ip", "-j", "link", "show"])
    if links.returncode != 0:
        raise RuntimeError("Cannot verify network namespace")
    rows = json.loads(links.stdout)
    if len(rows) != 1 or rows[0].get("ifname") != "lo":
        raise RuntimeError("Unexpected interfaces in configuration lab")
    for args in (["route", "show", "default"], ["-6", "route", "show", "default"]):
        result = command(["/usr/sbin/ip", *args])
        if result.returncode != 0 or result.stdout.strip():
            raise RuntimeError("Unexpected default route")


def keypair(core):
    result = command([core, "x25519"])
    if result.returncode != 0:
        raise RuntimeError("Xray ephemeral key generation failed")
    output = result.stdout.decode("ascii")
    private = re.findall(r"^PrivateKey: ([A-Za-z0-9_-]{43})$", output, re.M)
    public = re.findall(r"^Password \(PublicKey\): ([A-Za-z0-9_-]{43})$", output, re.M)
    if len(private) != 1 or len(public) != 1 or private[0] == public[0]:
        raise RuntimeError("Unexpected Xray X25519 key format")
    return private[0], public[0]


def pair(private, public, short_id, user_id, transport, flow):
    # These are disposable test configurations, not installable profiles.
    # All listeners, target and peer addresses are local to the namespace.
    server_stream = {"network": transport, "security": "reality",
        "realitySettings": {"show": False, "dest": f"{HOST}:{TARGET_PORT}",
            "serverNames": [SERVER_NAME], "privateKey": private,
            "shortIds": [short_id]}}
    client_stream = {"network": transport, "security": "reality",
        "realitySettings": {"fingerprint": "chrome", "serverName": SERVER_NAME,
            "publicKey": public, "shortId": short_id, "spiderX": "/"}}
    if transport == "xhttp":
        for stream in (server_stream, client_stream):
            stream["xhttpSettings"] = {"host": SERVER_NAME, "path": "/wnt-lab",
                                       "mode": "stream-one"}
    if transport == "grpc":
        for stream in (server_stream, client_stream):
            stream["grpcSettings"] = {"serviceName": "wnt-lab"}
    account = {"id": user_id, "flow": flow}
    server = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": HOST, "port": SERVER_PORT, "protocol": "vless",
                            "settings": {"clients": [account], "decryption": "none"},
                            "streamSettings": server_stream}],
              "outbounds": [{"protocol": "blackhole"}]}
    client = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": HOST, "port": SOCKS_PORT, "protocol": "socks",
                            "settings": {"auth": "noauth", "udp": False}}],
              "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
                  "address": HOST, "port": SERVER_PORT,
                  "users": [{**account, "encryption": "none"}]}]},
                  "streamSettings": client_stream}]}
    return server, client


def check(core, directory, name, config, *, reject=None):
    path = directory / (name + ".json")
    # Temporary directory and files are owner-only. Never print configurations.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(config, file)
    result = command([core, "run", "-test", "-config", str(path)])
    if reject is None:
        if result.returncode != 0:
            raise RuntimeError("Core rejected expected valid profile: " + name)
    else:
        if result.returncode == 0 or reject not in result.stdout + result.stderr:
            raise RuntimeError("Core failed expected incompatibility check: " + name)
    print("Xray configuration check:", name, "passed", flush=True)


def main():
    require_isolated()
    if len(sys.argv) != 2:
        raise RuntimeError("Expected independently verified Xray executable")
    core = str(Path(sys.argv[1]).resolve(strict=True))
    version = command([core, "version"])
    if (version.returncode != 0 or not re.search(
            rb"^Xray 26\.10\.31\b", version.stdout, re.M)):
        raise RuntimeError("Unexpected Xray core version")
    private, public = keypair(core)
    short_id, user_id = secrets.token_hex(8), str(uuid4())
    with tempfile.TemporaryDirectory(prefix="wnt-xray-config-") as directory:
        folder = Path(directory)
        for transport, flow in (("raw", "xtls-rprx-vision"), ("xhttp", ""), ("grpc", "")):
            server, client = pair(private, public, short_id, user_id, transport, flow)
            check(core, folder, transport + "-server", server)
            check(core, folder, transport + "-client", client)
        from vps_profile import profile
        vps_server, vps_client = profile(private, public, short_id, user_id)
        check(core, folder, "vps-bridge-server", vps_server)
        blocked_server, _ = profile(private, public, short_id, user_id, block_p2p=True)
        check(core, folder, "vps-p2p-deny-server", blocked_server)
        check(core, folder, "vps-loopback-published-client", vps_client)
        server, client = pair(private, public, short_id, user_id, "raw", "xtls-rprx-vision")
        bad = copy.deepcopy(client)
        bad["outbounds"][0]["streamSettings"]["network"] = "ws"
        check(core, folder, "reject-ws-reality", bad,
              reject=b"REALITY only supports RAW, XHTTP and gRPC")
        bad = copy.deepcopy(server)
        bad["inbounds"][0]["streamSettings"]["security"] = "xtls"
        check(core, folder, "reject-legacy-xtls", bad, reject=b"Legacy XTLS")
    require_isolated()


if __name__ == "__main__":
    main()
