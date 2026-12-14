"""Root-only disposable VM gate; no production installer or public endpoint."""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
from uuid import uuid4

PORT = 51820
BRIDGE = ipaddress.ip_network("192.0.2.0/29")
TUNNEL = ipaddress.ip_network("198.51.100.0/30")
ID = re.compile(r"[a-f0-9]{64}")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive"}
DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")


def run(*args, data=None, timeout=30, expected=(0,)):
    result = subprocess.run(args, input=data, text=True, capture_output=True,
                            env=ENV, timeout=timeout, check=False)
    if result.returncode not in expected or len(result.stdout) > 262144:
        raise RuntimeError("Fixed guest command failed")
    return result.stdout.strip()


def docker(*args, **kwargs):
    return run(*DOCKER, *args, **kwargs)


def stage(name):
    with open("/dev/ttyS1", "w") as serial:
        serial.write("WNT_WG_DEPLOY_STAGE:" + name + "\n")


def ids(kind):
    if kind == "container":
        values = docker("ps", "-aq", "--no-trunc").splitlines()
    else:
        values = docker("network", "ls", "-q", "--no-trunc").splitlines()
    if len(values) > 128 or len(set(values)) != len(values) or any(
            not ID.fullmatch(value) for value in values):
        raise RuntimeError("Incomplete Docker inventory")
    return set(values)


def inspect(kind, identity):
    rows = json.loads(docker("inspect", "--type", kind, identity))
    if type(rows) is not list or len(rows) != 1 or rows[0]["Id"] != identity:
        raise RuntimeError("Unexpected Docker identity")
    return rows[0]


def occupied_udp(bindings, port=PORT):
    if bindings is None:
        return False
    if type(bindings) is not dict:
        raise ValueError("Invalid Docker port inventory")
    found = False
    for key, entries in bindings.items():
        match = re.fullmatch(r"([0-9]{1,5})/(tcp|udp)", key)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("Unknown Docker port binding")
        if entries is None:
            continue
        if type(entries) is not list:
            raise ValueError("Invalid Docker binding list")
        for entry in entries:
            if (type(entry) is not dict or set(entry) != {"HostIp", "HostPort"}
                    or type(entry["HostIp"]) is not str
                    or type(entry["HostPort"]) is not str
                    or not re.fullmatch(r"[0-9]{1,5}", entry["HostPort"])
                    or not 1 <= int(entry["HostPort"]) <= 65535):
                raise ValueError("Incomplete Docker binding")
            if match[2] == "udp" and int(entry["HostPort"]) == port:
                found = True
    return found


def port_free():
    for cid in ids("container"):
        row = inspect("container", cid)
        if (occupied_udp(row["HostConfig"]["PortBindings"])
                or occupied_udp(row["NetworkSettings"]["Ports"])):
            return False
    # Actual exclusive IPv4 and IPv6 socket check, with no reuse options.
    # Docker still has to claim the port successfully during create/start.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6:
                v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                v4.bind(("0.0.0.0", PORT))
                v6.bind(("::", PORT))
    except OSError:
        return False
    return True


def subnet_clear():
    networks = []
    for family in ("-4", "-6"):
        for route in json.loads(run("/usr/sbin/ip", "-j", family, "route",
                                    "show", "table", "all")):
            dst = route["dst"]
            if dst != "default":
                networks.append(ipaddress.ip_network(dst, strict=False))
    for nid in ids("network"):
        for entry in inspect("network", nid)["IPAM"]["Config"] or []:
            networks.append(ipaddress.ip_network(entry["Subnet"], strict=False))
    return not any(net.version == planned.version and net.overlaps(planned)
                   for net in networks for planned in (BRIDGE, TUNNEL))


def main():
    import fcntl  # Linux-only runtime, parser tests also run on Windows.
    if (os.geteuid() != 0 or Path("/etc/wnt-docker-bootstrap-lab").is_symlink()
            or Path("/etc/wnt-docker-bootstrap-lab").read_text().strip() != "disposable-cloud-vm-v1"
            or run("/usr/bin/systemd-detect-virt") not in ("qemu", "kvm")):
        raise RuntimeError("Disposable VM required")
    os.umask(0o077)
    with open("/run/lock/wnt-vpn-deployment-lab.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy()


def deploy(*, alongside=None, durable_alongside=None, durable_state=None):
    stage("inventory")
    before_containers, before_networks = ids("container"), ids("network")
    if not subnet_clear() or not port_free():
        raise RuntimeError("Initial port or subnet conflict")
    # Prove an existing live UDP listener is refused before changes.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", PORT))
        if port_free():
            raise RuntimeError("Occupied UDP socket not detected")
    stage("prerequisites")
    run("/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=120",
        "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30",
        "-o", "Acquire::AllowInsecureRepositories=false",
        "-o", "APT::Get::AllowUnauthenticated=false", "-y",
        "--no-install-recommends", "install", "wireguard-tools", "iputils-ping", timeout=240)
    run("/usr/sbin/modprobe", "wireguard")
    suffix = uuid4().hex[:10]
    tag = "wnt-wg-vm-lab:" + suffix
    network = "wnt-wg-" + suffix
    iface = "wnt" + suffix
    label = "wnt.vm.lab=" + suffix
    created = []
    nid = image_id = None
    iface_created = False
    try:
        stage("image")
        docker("pull", "docker.io/library/ubuntu:24.04", timeout=180)
        digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}",
                                    "docker.io/library/ubuntu:24.04"))
        bases = [d for d in digests if re.fullmatch(
            r"(?:docker.io/library/|library/)?ubuntu@sha256:[a-f0-9]{64}", d)]
        if len(bases) != 1:
            raise RuntimeError("Base image digest unavailable")
        with tempfile.TemporaryDirectory(prefix="wnt-wg-build-") as folder:
            Path(folder, "Dockerfile").write_text(
                "FROM " + bases[0] + "\n"
                "RUN apt-get -o APT::Update::Error-Mode=any update "
                "&& apt-get -o APT::Get::AllowUnauthenticated=false "
                "-y --no-install-recommends install wireguard-tools iproute2 iputils-ping "
                "&& rm -rf /var/lib/apt/lists/*\n"
                "ENTRYPOINT [\"/usr/bin/sleep\",\"infinity\"]\n", encoding="ascii")
            docker("build", "--label", label, "--tag", tag, folder, timeout=600)
        image_id = docker("image", "inspect", "--format", "{{.Id}}", tag)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise RuntimeError("Unexpected image identity")

        def create(name, *args, command=()):
            cid = docker("create", "--name", name, "--label", label,
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--read-only", "--pids-limit", "64", "--memory", "256m",
                         "--log-driver", "none", *args, image_id, *command)
            if not ID.fullmatch(cid):
                raise RuntimeError("Unexpected container ID")
            created.append(cid)
            return cid

        def remove(cid):
            row = inspect("container", cid)
            if row["Config"]["Labels"].get("wnt.vm.lab") != suffix or row["Image"] != image_id:
                raise RuntimeError("Container ownership changed")
            docker("rm", "-f", cid)
            created.remove(cid)

        stage("conflict")
        # A stopped container reserves its published port even if the
        # corresponding kernel socket is absent.
        reserved = create(network + "-reserved", "--publish",
                          "127.0.0.1:51820:51820/udp")
        if port_free():
            raise RuntimeError("Stopped Docker binding not detected")
        remove(reserved)
        sentinel = create(network + "-sentinel", "--network", "none")
        sentinel_before = inspect("container", sentinel)
        if not port_free() or not subnet_clear():
            raise RuntimeError("Inventory changed before deployment")
        stage("deploy")
        nid = docker("network", "create", "--subnet", str(BRIDGE),
                     "--label", label, network)
        if not ID.fullmatch(nid):
            raise RuntimeError("Unexpected network ID")
        server = create(network + "-server", "--network", network, "--ip", "192.0.2.2",
                        "--publish", "127.0.0.1:51820:51820/udp",
                        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW")
        row = inspect("container", server)
        hc = row["HostConfig"]
        if (hc["Privileged"] or not hc["ReadonlyRootfs"] or row["Mounts"]
                or hc["PortBindings"] != {"51820/udp": [{"HostIp": "127.0.0.1", "HostPort": "51820"}]}
                or set(hc["CapDrop"]) != {"ALL"}
                or {x.removeprefix("CAP_") for x in hc["CapAdd"]} != {"NET_ADMIN", "NET_RAW"}
                or hc["NetworkMode"] != network):
            raise RuntimeError("Unexpected VPN container isolation")
        docker("start", server)
        running = inspect("container", server)
        if (not running["State"]["Running"] or running["NetworkSettings"]["Ports"] !=
                {"51820/udp": [{"HostIp": "127.0.0.1", "HostPort": "51820"}]}):
            raise RuntimeError("Published UDP port not verified")
        def inside(*args, **kwargs):
            return docker("exec", "-i", server, *args, **kwargs)
        inside("ip", "route", "del", "default")
        if inside("ip", "route", "show", "default") or inside("ip", "-6", "route", "show", "default"):
            raise RuntimeError("Unexpected container default route")
        stage("tunnel")
        server_key = inside("wg", "genkey")
        server_pub = inside("wg", "pubkey", data=server_key+"\n")
        client_key = run("/usr/bin/wg", "genkey")
        client_pub = run("/usr/bin/wg", "pubkey", data=client_key+"\n")
        inside("ip", "link", "add", "labwg0", "type", "wireguard")
        inside("wg", "setconf", "labwg0", "/dev/stdin", data=(
            "[Interface]\nPrivateKey = "+server_key+"\nListenPort = 51820\n"
            "[Peer]\nPublicKey = "+client_pub+"\nAllowedIPs = 198.51.100.2/32\n"))
        inside("ip", "addr", "add", "198.51.100.1/30", "dev", "labwg0")
        inside("ip", "link", "set", "labwg0", "up")
        run("/usr/sbin/ip", "link", "add", iface, "type", "wireguard")
        iface_created = True
        run("/usr/bin/wg", "setconf", iface, "/dev/stdin", data=(
            "[Interface]\nPrivateKey = "+client_key+"\n[Peer]\nPublicKey = "+server_pub+
            "\nAllowedIPs = 198.51.100.1/32\nEndpoint = 127.0.0.1:51820\n"))
        run("/usr/sbin/ip", "addr", "add", "198.51.100.2/32", "dev", iface)
        run("/usr/sbin/ip", "link", "set", iface, "up")
        run("/usr/sbin/ip", "route", "add", "198.51.100.1/32", "dev", iface)
        route = json.loads(run("/usr/sbin/ip", "-j", "route", "get", "198.51.100.1"))
        if len(route) != 1 or route[0]["dev"] != iface:
            raise RuntimeError("Wrong tunnel route")
        run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.1")
        inside("ping", "-I", "labwg0", "-n", "-c", "3", "-W", "3", "198.51.100.2")
        for handshake, transfer, peer in (
            (inside("wg", "show", "labwg0", "latest-handshakes"),
             inside("wg", "show", "labwg0", "transfer"), client_pub),
            (run("/usr/bin/wg", "show", iface, "latest-handshakes"),
             run("/usr/bin/wg", "show", iface, "transfer"), server_pub)):
            h, t = handshake.split(), transfer.split()
            if len(h) != 2 or h[0] != peer or int(h[1]) <= 0 or len(t) != 3 or t[0] != peer or min(map(int, t[1:])) <= 0:
                raise RuntimeError("Encrypted traffic not verified")
        if alongside is not None:
            def health():
                if not inspect("container", server)["State"]["Running"]:
                    raise RuntimeError("Concurrent wg server stopped")
                run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.1")
                inside("ping", "-I", "labwg0", "-n", "-c", "3", "-W", "3", "198.51.100.2")
            alongside(health)
            health()
        # Rotate the disposable client identity without changing its IP address.
        survivor_key = run("/usr/bin/wg", "genkey")
        survivor_pub = run("/usr/bin/wg", "pubkey", data=survivor_key+"\n")
        # Save only the intended post-revocation configuration in a private
        # lab directory. Never log the private key or use a production path.
        stage("revoke")
        inside("wg", "set", "labwg0", "peer", client_pub, "remove")
        if inside("wg", "show", "labwg0", "peers"):
            raise RuntimeError("Peer removal failed")
        run("/usr/bin/ping", "-I", iface, "-n", "-c", "1", "-W", "2",
            "198.51.100.1", expected=(1,))
        inside("wg", "set", "labwg0", "peer", survivor_pub,
               "allowed-ips", "198.51.100.2/32")
        if inside("wg", "show", "labwg0", "peers") != survivor_pub:
            raise RuntimeError("Replacement peer admission failed")
        stage("restart-export")
        with tempfile.TemporaryDirectory(prefix="wnt-wg-restart-", dir="/var/tmp") as directory:
            saved = Path(directory, "labwg0.conf")
            # Kernel export is authoritative for this disposable interface.
            # The export must include the survivor, and exclude the revoked peer.
            config = inside("wg", "showconf", "labwg0")
            if client_pub in config or survivor_pub not in config:
                raise RuntimeError("Unexpected post-revocation config")
            fd = os.open(saved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(config + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            # Replace the manually configured lab container with an
            # independently started instance of the same reviewed image.
            # Only the post-revocation config is mounted; the original key
            # is never written to the persistent server config.
            startup = (
                "set -eu; "
                "ip route del default; "
                "test -z \"$(ip route show default)\"; "
                "test -z \"$(ip -6 route show default)\"; "
                "ip link add labwg0 type wireguard; "
                "wg setconf labwg0 /wnt/labwg0.conf; "
                "ip addr add 198.51.100.1/30 dev labwg0; "
                "ip link set labwg0 up; "
                "exec /usr/bin/sleep infinity")
            stage("restart-stop")
            remove(server)
            server = create(network + "-durable", "--network", network,
                            "--ip", "192.0.2.2",
                            "--publish", "127.0.0.1:51820:51820/udp",
                            "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                            "--restart", "unless-stopped",
                            "--mount", f"type=bind,src={saved},dst=/wnt/labwg0.conf,readonly",
                            "--entrypoint", "/bin/sh", command=("-c", startup))
            row = inspect("container", server)
            mounts = row["Mounts"]
            if (row["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
                    or len(mounts) != 1 or mounts[0]["RW"]
                    or mounts[0]["Source"] != str(saved)
                    or mounts[0]["Destination"] != "/wnt/labwg0.conf"):
                raise RuntimeError("Unexpected durable container policy")
            docker("start", server)
            stage("restart-restore")
            import time
            def ready():
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    current = inspect("container", server)
                    if (current["State"]["Running"] and
                            inside("wg", "show", "interfaces") == "labwg0" and
                            inside("ip", "-j", "addr", "show", "dev", "labwg0",
                                   expected=(0, 1))):
                        if (inside("wg", "show", "labwg0", "public-key") == server_pub
                                and inside("wg", "show", "labwg0", "peers") == survivor_pub):
                            return
                    time.sleep(0.5)
                raise RuntimeError("Durable WireGuard startup timeout")
            ready()
            # Restart the same container. Its entrypoint, not this harness,
            # must reconstruct the tunnel using the mounted configuration.
            docker("restart", server, timeout=60)
            ready()
            if (inside("ip", "route", "show", "default")
                    or inside("ip", "-6", "route", "show", "default")):
                raise RuntimeError("Unexpected durable default route")
            stage("restart-revoked")
            # Clear stale client session by removing/re-adding the peer.
            run("/usr/bin/wg", "set", iface, "peer", server_pub, "remove")
            run("/usr/bin/wg", "set", iface, "peer", server_pub,
                "allowed-ips", "198.51.100.1/32", "endpoint", "127.0.0.1:51820")
            run("/usr/bin/ping", "-I", iface, "-n", "-c", "1", "-W", "2",
                "198.51.100.1", expected=(1,))
            stage("restart-survivor")
            # Reuse the disposable client interface with the surviving key.
            run("/usr/bin/wg", "setconf", iface, "/dev/stdin", data=(
                "[Interface]\nPrivateKey = "+survivor_key+"\n[Peer]\nPublicKey = "+server_pub+
                "\nAllowedIPs = 198.51.100.1/32\nEndpoint = 127.0.0.1:51820\n"))
            run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.1")
            if inside("wg", "show", "labwg0", "peers") != survivor_pub:
                raise RuntimeError("Revoked peer reappeared")
            if durable_alongside is not None:
                def durable_health():
                    ready()
                    run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.1")
                    inside("ping", "-I", "labwg0", "-n", "-c", "3", "-W", "3", "198.51.100.2")
                if durable_state is not None:
                    durable_state("wg", server, saved, server_pub, survivor_pub)
                durable_alongside(durable_health)
                durable_health()
        run("/usr/bin/ping", "-n", "-c", "1", "-W", "2", "192.0.2.2")
        if (not inspect("container", server)["State"]["Running"]
                or inspect("container", sentinel) != sentinel_before):
            raise RuntimeError("Unexpected container loss")
    finally:
        stage("cleanup")
        failures = []
        if iface_created:
            try:
                run("/usr/sbin/ip", "link", "del", iface)
            except Exception:
                failures.append("interface")
        for cid in reversed(created.copy()):
            try:
                remove(cid)
            except Exception:
                failures.append("container")
        if nid and ID.fullmatch(nid):
            try:
                if inspect("network", nid)["Labels"].get("wnt.vm.lab") != suffix:
                    raise RuntimeError("Network ownership changed")
                docker("network", "rm", nid)
            except Exception:
                failures.append("network")
        if image_id and re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            try:
                if (docker("image", "inspect", "--format", "{{.Id}}", tag) != image_id
                        or docker("image", "inspect", "--format", '{{index .Config.Labels "wnt.vm.lab"}}', tag) != suffix):
                    raise RuntimeError("Image identity changed")
                docker("image", "rm", tag)
            except Exception:
                failures.append("image")
        if failures or ids("container") != before_containers or ids("network") != before_networks:
            raise RuntimeError("Deployment cleanup or resource preservation failed")
    if not port_free():
        raise RuntimeError("Port not released")
    print("WNT_WG_DEPLOYMENT_OK", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never print key-bearing subprocess output, commands or tracebacks.
        raise SystemExit("WireGuard disposable deployment failed") from None
