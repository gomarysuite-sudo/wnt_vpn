"""Root-only disposable VM gate; no production installer or public endpoint."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
import tempfile
from uuid import uuid4

PORT = 51821
PARAMS = {"H1": "101", "H2": "102", "H3": "103", "H4": "104", "S1": "16", "S2": "24"}
MAX_BINARY = 32 * 1024 * 1024
BINARIES = ("amneziawg-go", "awg")
BRIDGE = ipaddress.ip_network("192.0.2.16/29")
TUNNEL = ipaddress.ip_network("198.51.100.4/30")
ID = re.compile(r"[a-f0-9]{64}")
EXPECTED_BINARIES = None
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive"}
DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")


def run(*args, data=None, timeout=30, expected=(0,)):
    result = subprocess.run(args, input=data, text=True, capture_output=True,
                            env=ENV, timeout=timeout, check=False)
    if result.returncode not in expected or len(result.stdout) > 262144:
        # Only a fixed classification of image-build errors, never raw
        # daemon output, configuration, commands or key-bearing data.
        if args[:len(DOCKER)] == DOCKER and args[len(DOCKER):len(DOCKER)+1] == ("build",):
            diagnostic = (result.stdout + result.stderr).lower()
            reason = "other"
            for category, markers in (
                    ("builder-feature", ("buildkit", "unknown flag", "unknown instruction")),
                    ("package", ("unable to locate package", "failed to fetch", "apt-get")),
                    ("storage", ("no space left", "disk quota exceeded")),
                    ("network", ("i/o timeout", "temporary failure resolving", "connection refused")),
                    ("permission", ("permission denied", "operation not permitted"))):
                if any(marker in diagnostic for marker in markers):
                    reason = category
                    break
            stage("image-error-" + reason)
        raise RuntimeError("Fixed guest command failed")
    return result.stdout.strip()


def docker(*args, **kwargs):
    return run(*DOCKER, *args, **kwargs)


def stage(name):
    with open("/dev/ttyS1", "w") as serial:
        serial.write("WNT_AWG_DEPLOY_STAGE:" + name + "\n")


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


def receive_binaries(folder):
    # Digests are embedded in the fixed reviewed SSH command, not the
    # incoming envelope. Limit sizes before allocation and verify all bytes.
    manifest = EXPECTED_BINARIES
    if type(manifest) is not dict or set(manifest) != set(BINARIES):
        raise RuntimeError("Missing build provenance")
    for name in BINARIES:
        size, digest = manifest[name]
        if type(size) is not int or not 1 <= size <= MAX_BINARY or not ID.fullmatch(digest):
            raise RuntimeError("Invalid binary manifest")
        data = sys.stdin.buffer.read(size)
        if len(data) != size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            raise RuntimeError("Binary verification failed")
        if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
            raise RuntimeError("Expected Linux AMD64 ELF")
        path = folder / name
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o500)
    if sys.stdin.buffer.read(1):
        raise RuntimeError("Unexpected trailing binary data")


def main():
    import fcntl  # Linux-only runtime, parser tests also run on Windows.
    if (os.geteuid() != 0 or Path("/etc/wnt-docker-bootstrap-lab").is_symlink()
            or Path("/etc/wnt-docker-bootstrap-lab").read_text().strip() != "disposable-cloud-vm-v1"
            or run("/usr/bin/systemd-detect-virt") not in ("qemu", "kvm")):
        raise RuntimeError("Disposable VM required")
    os.umask(0o077)
    with open("/run/lock/wnt-vpn-deployment-lab.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="wnt-awg-payload-", dir="/var/tmp") as folder:
            stage("binary-verify")
            receive_binaries(Path(folder))
            deploy(Path(folder))


def deploy(payload, *, alongside=None, durable_alongside=None, durable_state=None):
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
        "--no-install-recommends", "install", "iputils-ping", timeout=240)
    run("/usr/sbin/modprobe", "tun")
    if not stat.S_ISCHR(Path("/dev/net/tun").stat().st_mode):
        raise RuntimeError("TUN device missing")
    suffix = uuid4().hex[:10]
    tag = "wnt-awg-vm-lab:" + suffix
    network = "wnt-awg-" + suffix
    iface = "wnt" + suffix
    label = "wnt.vm.lab=" + suffix
    created = []
    nid = image_id = None
    client = None
    owns_uapi = False
    try:
        stage("image")
        stage("image-pull")
        docker("pull", "docker.io/library/ubuntu:24.04", timeout=180)
        stage("image-digest")
        digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}",
                                    "docker.io/library/ubuntu:24.04"))
        bases = [d for d in digests if re.fullmatch(
            r"(?:docker.io/library/|library/)?ubuntu@sha256:[a-f0-9]{64}", d)]
        if len(bases) != 1:
            raise RuntimeError("Base image digest unavailable")
        with tempfile.TemporaryDirectory(prefix="wnt-awg-build-") as folder:
            for name in BINARIES:
                Path(folder, name).write_bytes((payload / name).read_bytes())
            Path(folder, "Dockerfile").write_text(
                "FROM " + bases[0] + "\n"
                "RUN apt-get -o APT::Update::Error-Mode=any update "
                "&& apt-get -o APT::Get::AllowUnauthenticated=false "
                "-y --no-install-recommends install iproute2 iputils-ping "
                "&& rm -rf /var/lib/apt/lists/*\n"
                "COPY amneziawg-go /usr/local/bin/amneziawg-go\n"
                "COPY awg /usr/local/bin/awg\n"
                "RUN chmod 0555 /usr/local/bin/amneziawg-go /usr/local/bin/awg\n"
                "ENV LOG_LEVEL=silent\n"
                "ENTRYPOINT [\"/usr/bin/sleep\",\"infinity\"]\n", encoding="ascii")
            # Ubuntu docker.io may use the legacy builder, which does not
            # support COPY --chmod. Use portable COPY plus explicit chmod.
            stage("image-build")
            docker("build", "--label", label, "--tag", tag, folder, timeout=600)
        stage("image-identity")
        image_id = docker("image", "inspect", "--format", "{{.Id}}", tag)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise RuntimeError("Unexpected image identity")

        stage("binary-runtime")
        # Execute both verified files from the exact built image before
        # allocating any VPN network or starting a privileged engine.
        for binary, argument in (("amneziawg-go", "--version"), ("awg", "--version")):
            docker("run", "--rm", "--pull", "never", "--network", "none",
                   "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--user", "65532:65532", "--pids-limit", "64", "--memory", "256m",
                   "--log-driver", "none", "--entrypoint", "/usr/local/bin/" + binary,
                   image_id, argument)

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
                          "127.0.0.1:51821:51821/udp")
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
        server = create(network + "-server", "--network", network, "--ip", "192.0.2.18",
                        "--publish", "127.0.0.1:51821:51821/udp",
                        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                        "--device", "/dev/net/tun:/dev/net/tun:rw",
                        "--tmpfs", "/run/amneziawg:rw,noexec,nosuid,nodev,size=1m,mode=0700",
                        "--entrypoint", "/usr/local/bin/amneziawg-go", command=("-f", "labawg0"))
        row = inspect("container", server)
        hc = row["HostConfig"]
        if (hc["Privileged"] or not hc["ReadonlyRootfs"] or any(m["Type"] != "tmpfs" or m["Destination"] != "/run/amneziawg" for m in row["Mounts"])
                or set(hc["Tmpfs"] or {}) != {"/run/amneziawg"}
                or hc["Devices"] != [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rw"}]
                or hc["PortBindings"] != {"51821/udp": [{"HostIp": "127.0.0.1", "HostPort": "51821"}]}
                or set(hc["CapDrop"]) != {"ALL"}
                or {x.removeprefix("CAP_") for x in hc["CapAdd"]} != {"NET_ADMIN", "NET_RAW"}
                or hc["NetworkMode"] != network):
            raise RuntimeError("Unexpected VPN container isolation")
        docker("start", server)
        running = inspect("container", server)
        if (not running["State"]["Running"] or running["NetworkSettings"]["Ports"] !=
                {"51821/udp": [{"HostIp": "127.0.0.1", "HostPort": "51821"}]}):
            raise RuntimeError("Published UDP port not verified")
        def inside(*args, **kwargs):
            return docker("exec", "-i", server, *args, **kwargs)
        inside("ip", "route", "del", "default")
        if inside("ip", "route", "show", "default") or inside("ip", "-6", "route", "show", "default"):
            raise RuntimeError("Unexpected container default route")
        stage("tunnel")
        tool = str(payload / "awg")
        # No host AWG state may pre-exist. The VM is discarded afterwards.
        uapi = Path("/run/amneziawg")
        stage("uapi-admission")
        if uapi.exists() or uapi.is_symlink():
            raise RuntimeError("Unexpected existing AWG UAPI state")
        owns_uapi = True
        stage("uapi-start")
        client = subprocess.Popen([str(payload / "amneziawg-go"), "-f", iface],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env={**ENV, "LOG_LEVEL": "silent"})
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if client.poll() is not None or not inspect("container", server)["State"]["Running"]:
                raise RuntimeError("AWG engine exited")
            if ("labawg0" in inside("awg", "show", "interfaces").split()
                    and iface in run(tool, "show", "interfaces").split()):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("AWG readiness timeout")
        server_key = inside("awg", "genkey")
        server_pub = inside("awg", "pubkey", data=server_key+"\n")
        client_key = run(tool, "genkey")
        client_pub = run(tool, "pubkey", data=client_key+"\n")
        if server_pub == client_pub:
            raise RuntimeError("Duplicate peer keys")
        params = "".join(f"{key} = {value}\n" for key, value in PARAMS.items())
        inside("awg", "setconf", "labawg0", "/dev/stdin", data=(
            "[Interface]\nPrivateKey = "+server_key+"\nListenPort = 51821\n"+params+
            "[Peer]\nPublicKey = "+client_pub+"\nAllowedIPs = 198.51.100.6/32\n"))
        inside("ip", "addr", "add", "198.51.100.5/30", "dev", "labawg0")
        inside("ip", "link", "set", "labawg0", "up")
        run(tool, "setconf", iface, "/dev/stdin", data=(
            "[Interface]\nPrivateKey = "+client_key+"\n"+params+
            "[Peer]\nPublicKey = "+server_pub+
            "\nAllowedIPs = 198.51.100.5/32\nEndpoint = 127.0.0.1:51821\n"))
        for observed in (inside("awg", "showconf", "labawg0"), run(tool, "showconf", iface)):
            for key, value in PARAMS.items():
                if not re.search(r"^" + key + r"\s*=\s*" + value + r"$", observed, re.M):
                    raise RuntimeError("Missing fixed AWG test parameter")
        run("/usr/sbin/ip", "addr", "add", "198.51.100.6/32", "dev", iface)
        run("/usr/sbin/ip", "link", "set", iface, "up")
        run("/usr/sbin/ip", "route", "add", "198.51.100.5/32", "dev", iface)
        route = json.loads(run("/usr/sbin/ip", "-j", "route", "get", "198.51.100.5"))
        if len(route) != 1 or route[0]["dev"] != iface:
            raise RuntimeError("Wrong tunnel route")
        run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.5")
        inside("ping", "-I", "labawg0", "-n", "-c", "3", "-W", "3", "198.51.100.6")
        for handshake, transfer, peer in (
            (inside("awg", "show", "labawg0", "latest-handshakes"),
             inside("awg", "show", "labawg0", "transfer"), client_pub),
            (run(tool, "show", iface, "latest-handshakes"),
             run(tool, "show", iface, "transfer"), server_pub)):
            h, t = handshake.split(), transfer.split()
            if len(h) != 2 or h[0] != peer or int(h[1]) <= 0 or len(t) != 3 or t[0] != peer or min(map(int, t[1:])) <= 0:
                raise RuntimeError("Encrypted traffic not verified")
        if alongside is not None:
            def health():
                if not inspect("container", server)["State"]["Running"]:
                    raise RuntimeError("Concurrent awg server stopped")
                run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.5")
                inside("ping", "-I", "labawg0", "-n", "-c", "3", "-W", "3", "198.51.100.6")
            alongside(health)
            health()
        stage("revoke")
        inside("awg", "set", "labawg0", "peer", client_pub, "remove")
        if inside("awg", "show", "labawg0", "peers"):
            raise RuntimeError("Peer removal failed")
        run("/usr/bin/ping", "-I", iface, "-n", "-c", "1", "-W", "2",
            "198.51.100.5", expected=(1,))
        # Rotate only the client key, preserving the proven lab topology.
        replacement_key = run(tool, "genkey")
        replacement_pub = run(tool, "pubkey", data=replacement_key+"\n")
        if replacement_pub in (client_pub, server_pub):
            raise RuntimeError("Duplicate replacement key")
        inside("awg", "set", "labawg0", "peer", replacement_pub,
               "allowed-ips", "198.51.100.6/32")
        if inside("awg", "show", "labawg0", "peers") != replacement_pub:
            raise RuntimeError("Replacement peer admission failed")
        stage("restart-export")
        with tempfile.TemporaryDirectory(prefix="wnt-awg-restart-", dir="/var/tmp") as directory:
            saved = Path(directory, "labawg0.conf")
            config = inside("awg", "showconf", "labawg0")
            if client_pub in config or replacement_pub not in config:
                raise RuntimeError("Unexpected post-revocation config")
            fd = os.open(saved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(config + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            # Keep the engine supervised by PID 1; an engine failure must
            # terminate the container rather than leave a fake healthy shell.
            startup = (
                "set -eu; "
                "ip route del default; "
                "test -z \"$(ip route show default)\"; "
                "test -z \"$(ip -6 route show default)\"; "
                "amneziawg-go -f labawg0 & engine=$!; "
                "trap 'kill \"$engine\" 2>/dev/null || :; wait \"$engine\" || :' EXIT; "
                "trap 'exit 143' TERM INT; "
                "i=0; until test \"$(awg show interfaces)\" = labawg0; do "
                "kill -0 \"$engine\"; i=$((i+1)); test \"$i\" -lt 100; sleep 0.2; done; "
                "awg setconf labawg0 /wnt/labawg0.conf; "
                "ip addr add 198.51.100.5/30 dev labawg0; "
                "ip link set labawg0 up; "
                "wait \"$engine\"")
            stage("restart-stop")
            remove(server)
            server = create(network + "-durable", "--network", network,
                            "--ip", "192.0.2.18",
                            "--publish", "127.0.0.1:51821:51821/udp",
                            "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                            "--device", "/dev/net/tun:/dev/net/tun:rw",
                            "--tmpfs", "/run/amneziawg:rw,noexec,nosuid,nodev,size=1m,mode=0700",
                            "--restart", "unless-stopped",
                            "--mount", f"type=bind,src={saved},dst=/wnt/labawg0.conf,readonly",
                            "--entrypoint", "/bin/sh", command=("-c", startup))
            row = inspect("container", server)
            mounts = [m for m in row["Mounts"] if m["Type"] == "bind"]
            if (row["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
                    or len(mounts) != 1 or mounts[0]["RW"]
                    or mounts[0]["Source"] != str(saved)
                    or mounts[0]["Destination"] != "/wnt/labawg0.conf"):
                raise RuntimeError("Unexpected durable AWG container policy")
            docker("start", server)
            stage("restart-restore")
            def ready():
                deadline = time.monotonic() + 40
                while time.monotonic() < deadline:
                    current = inspect("container", server)
                    if client.poll() is not None:
                        raise RuntimeError("AWG client exited")
                    if current["State"]["Running"]:
                        try:
                            if (inside("awg", "show", "interfaces") == "labawg0"
                                    and inside("awg", "show", "labawg0", "public-key") == server_pub
                                    and inside("awg", "show", "labawg0", "peers") == replacement_pub
                                    and "198.51.100.5/30" in inside("ip", "-o", "addr", "show", "dev", "labawg0")):
                                return
                        except RuntimeError:
                            pass  # bounded readiness polling only
                    time.sleep(0.5)
                raise RuntimeError("Durable AWG startup timeout")
            ready()
            docker("restart", server, timeout=60)
            ready()
            if (inside("ip", "route", "show", "default")
                    or inside("ip", "-6", "route", "show", "default")):
                raise RuntimeError("Unexpected durable AWG default route")
            observed = inside("awg", "showconf", "labawg0")
            for key, value in PARAMS.items():
                if not re.search(r"^" + key + r"\s*=\s*" + value + r"$", observed, re.M):
                    raise RuntimeError("Missing restored AWG test parameter")
            stage("restart-revoked")
            run(tool, "set", iface, "peer", server_pub, "remove")
            run(tool, "set", iface, "peer", server_pub,
                "allowed-ips", "198.51.100.5/32", "endpoint", "127.0.0.1:51821")
            run("/usr/bin/ping", "-I", iface, "-n", "-c", "1", "-W", "2",
                "198.51.100.5", expected=(1,))
            stage("restart-survivor")
            run(tool, "setconf", iface, "/dev/stdin", data=(
                "[Interface]\nPrivateKey = "+replacement_key+"\n"+params+
                "[Peer]\nPublicKey = "+server_pub+
                "\nAllowedIPs = 198.51.100.5/32\nEndpoint = 127.0.0.1:51821\n"))
            run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.5")
            inside("ping", "-I", "labawg0", "-n", "-c", "3", "-W", "3", "198.51.100.6")
            if inside("awg", "show", "labawg0", "peers") != replacement_pub:
                raise RuntimeError("Revoked AWG peer reappeared")
            if durable_alongside is not None:
                def durable_health():
                    ready()
                    run("/usr/bin/ping", "-I", iface, "-n", "-c", "3", "-W", "3", "198.51.100.5")
                    inside("ping", "-I", "labawg0", "-n", "-c", "3", "-W", "3", "198.51.100.6")
                if durable_state is not None:
                    durable_state("awg", server, saved, server_pub, replacement_pub)
                durable_alongside(durable_health)
                durable_health()
        run("/usr/bin/ping", "-n", "-c", "1", "-W", "2", "192.0.2.18")
        if (not inspect("container", server)["State"]["Running"]
                or inspect("container", sentinel) != sentinel_before):
            raise RuntimeError("Unexpected container loss")
    finally:
        stage("cleanup")
        failures = []
        if client is not None:
            try:
                client.terminate()
                try:
                    client.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=10)
                if run("/usr/sbin/ip", "-j", "link", "show", "dev", iface, expected=(0, 1)) not in ("", "[]"):
                    raise RuntimeError("AWG client interface survived")
                # The engine may leave its empty runtime directory behind.
                # Remove only a directory absent before this owned process
                # started; never recurse or remove unexpected socket files.
                if owns_uapi and (uapi.exists() or uapi.is_symlink()):
                    if uapi.is_symlink() or not uapi.is_dir() or uapi.stat().st_uid != 0:
                        raise RuntimeError("Unexpected AWG runtime directory")
                    uapi.rmdir()
                stage("uapi-cleaned")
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
    print("WNT_AWG_DEPLOYMENT_OK", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never print key-bearing subprocess output, commands or tracebacks.
        raise SystemExit("AmneziaWG disposable deployment failed") from None
