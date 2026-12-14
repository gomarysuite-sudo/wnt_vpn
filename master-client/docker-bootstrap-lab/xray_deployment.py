"""Guest-only program; the SSH harness prepends the reviewed vps_profile module."""
import copy
from contextlib import contextmanager
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

EXPECTED_CORE = None
MAX_CORE = 100 * 1024 * 1024
DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
LABEL = "wnt.xray.vm.lab"
USER = "65532:65532"
ID = re.compile(r"[a-f0-9]{64}")


def stage(name):
    with open("/dev/ttyS1", "w") as stream:
        stream.write("WNT_XRAY_DEPLOY_STAGE:" + name + "\n")


def run(*args, timeout=30):
    result = subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode or len(result.stdout) + len(result.stderr) > 262144:
        raise RuntimeError("Fixed Xray deployment command failed")
    return result.stdout.decode("utf-8").strip()


def docker(*args, **kwargs):
    return run(*DOCKER, *args, **kwargs)


def ids(kind):
    raw = (docker("ps", "-aq", "--no-trunc") if kind == "container"
           else docker("network", "ls", "-q", "--no-trunc"))
    values = raw.splitlines()
    if len(values) > 128 or len(set(values)) != len(values) or any(
            not ID.fullmatch(value) for value in values):
        raise RuntimeError("Incomplete Docker inventory")
    return set(values)


def inspect(kind, identity):
    rows = json.loads(docker("inspect", "--type", kind, identity))
    if type(rows) is not list or len(rows) != 1 or rows[0]["Id"] != identity:
        raise RuntimeError("Unexpected Docker identity")
    return rows[0]


def occupied_tcp(bindings):
    if bindings is None:
        return False
    if type(bindings) is not dict:
        raise ValueError("Invalid bindings")
    occupied = False
    for name, entries in bindings.items():
        match = re.fullmatch(r"([0-9]{1,5})/(tcp|udp)", name)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("Invalid port")
        if entries is None:
            continue
        if type(entries) is not list:
            raise ValueError("Invalid binding list")
        for entry in entries:
            if (type(entry) is not dict or set(entry) != {"HostIp", "HostPort"}
                    or type(entry["HostIp"]) is not str
                    or type(entry["HostPort"]) is not str
                    or not re.fullmatch(r"[0-9]{1,5}", entry["HostPort"])
                    or not 1 <= int(entry["HostPort"]) <= 65535):
                raise ValueError("Incomplete binding")
            if match[2] == "tcp" and int(entry["HostPort"]) == PUBLISH_PORT:
                occupied = True
    return occupied


def port_free(*, after_test=False):
    for cid in ids("container"):
        row = inspect("container", cid)
        if (occupied_tcp(row["HostConfig"]["PortBindings"])
                or occupied_tcp(row["NetworkSettings"]["Ports"])):
            return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as v4:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as v6:
                v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                # After the local TCP test, closed connections may still be
                # in TIME_WAIT. Require actual listener acquisition without
                # SO_REUSEPORT; never relax the initial admission check.
                if after_test:
                    for sock in (v4, v6):
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                v4.bind(("0.0.0.0", PUBLISH_PORT))
                v6.bind(("::", PUBLISH_PORT))
                v4.listen(1)
                v6.listen(1)
    except OSError:
        return False
    return True


def subnet_clear():
    networks = []
    for family in ("-4", "-6"):
        for route in json.loads(run("/usr/sbin/ip", "-j", family, "route",
                                    "show", "table", "all")):
            networks.append(route["dst"])
    for nid in ids("network"):
        for entry in inspect("network", nid)["IPAM"]["Config"] or []:
            networks.append(entry["Subnet"])
    return not overlap(networks)


def receive_core(path):
    if type(EXPECTED_CORE) is not tuple or len(EXPECTED_CORE) != 2:
        raise ValueError("Missing core manifest")
    size, digest = EXPECTED_CORE
    if type(size) is not int or not 64 <= size <= MAX_CORE or not ID.fullmatch(digest):
        raise ValueError("Invalid core manifest")
    data = sys.stdin.buffer.read(size)
    if (len(data) != size or sys.stdin.buffer.read(1)
            or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest)
            or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00"):
        raise ValueError("Invalid core payload")
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o500)


def keypair(core):
    output = run(str(core), "x25519")
    private = re.findall(r"^PrivateKey: ([A-Za-z0-9_-]{43})$", output, re.M)
    public = re.findall(r"^Password \(PublicKey\): ([A-Za-z0-9_-]{43})$", output, re.M)
    if len(private) != 1 or len(public) != 1:
        raise ValueError("Unexpected core key output")
    return private[0], public[0]


def config_file(folder, name, config, mode=0o600):
    path = folder / (name + ".json")
    with path.open("x", encoding="ascii") as stream:
        json.dump(config, stream)
    path.chmod(mode)
    return path


@contextmanager
def process(core, path):
    with subprocess.Popen([str(core), "run", "-config", str(path)], env=ENV,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def wait_listener(port, alive, host=PUBLISH_HOST):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if not alive():
            raise RuntimeError("Core stopped before readiness")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("Listener readiness timeout")


@contextmanager
def fixtures(folder, nonce, body, hits):
    cert, keyfile = folder / "cover.crt", folder / "cover.key"
    run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-days", "1", "-subj", "/CN=" + SERVER_NAME,
        "-addext", "subjectAltName=DNS:" + SERVER_NAME,
        "-keyout", str(keyfile), "-out", str(cert))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(keyfile))
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    class CoverHandler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(8)
            try:
                with ctx.wrap_socket(self.request, server_side=True) as tls:
                    tls.recv(4096)
            except OSError:
                pass

    class CoverServer(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    class Sink(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            hits.append(self.path)
            if self.path != "/" + nonce:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with CoverServer((GATEWAY, COVER_PORT), CoverHandler) as cover:
        with http.server.ThreadingHTTPServer((GATEWAY, SINK_PORT), Sink) as sink:
            workers = [(server, threading.Thread(target=server.serve_forever, daemon=True))
                       for server in (cover, sink)]
            for _, worker in workers:
                worker.start()
            try:
                trust = ssl.create_default_context(cafile=str(cert))
                trust.minimum_version = ssl.TLSVersion.TLSv1_3
                trust.set_alpn_protocols(["h2", "http/1.1"])
                with socket.create_connection((GATEWAY, COVER_PORT), timeout=5) as raw:
                    with trust.wrap_socket(raw, server_hostname=SERVER_NAME) as tls:
                        if tls.version() != "TLSv1.3":
                            raise RuntimeError("Cover TLS not verified")
                yield
            finally:
                for server, worker in workers:
                    server.shutdown()
                    worker.join(timeout=5)
                    if worker.is_alive():
                        raise RuntimeError("Fixture failed to stop")


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Local SOCKS EOF")
        data.extend(chunk)
    return bytes(data)


def request(nonce):
    # Only the fixed synthetic gateway HTTP sink is requested.
    with socket.create_connection((PUBLISH_HOST, SOCKS_PORT), timeout=5) as sock:
        sock.settimeout(20)
        sock.sendall(b"\x05\x01\x00")
        if exact(sock, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS greeting refused")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(GATEWAY)
                     + struct.pack("!H", SINK_PORT))
        head = exact(sock, 4)
        if head[:3] != b"\x05\x00\x00":
            raise ConnectionError("SOCKS connect refused")
        if head[3] == 1:
            exact(sock, 4)
        elif head[3] == 4:
            exact(sock, 16)
        elif head[3] == 3:
            exact(sock, exact(sock, 1)[0])
        else:
            raise ConnectionError("Unexpected SOCKS address")
        exact(sock, 2)
        sock.sendall(("GET /" + nonce + " HTTP/1.1\r\nHost: wnt-lab.invalid\r\n"
                      "Connection: close\r\n\r\n").encode("ascii"))
        reply = bytearray()
        deadline = time.monotonic() + 20
        while len(reply) <= 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Local HTTP deadline")
            sock.settimeout(remaining)
            part = sock.recv(1024)
            if not part:
                break
            reply.extend(part)
            headers, sep, payload = reply.partition(b"\r\n\r\n")
            if sep:
                lengths = re.findall(rb"(?im)^Content-Length: ([0-9]{1,4})\r?$", headers)
                if len(lengths) != 1 or int(lengths[0]) > 4096:
                    raise RuntimeError("Invalid local HTTP framing")
                if len(payload) >= int(lengths[0]):
                    break
        if len(reply) > 4096:
            raise RuntimeError("Local HTTP response too large")
        return bytes(reply)


def deploy(folder, core, *, alongside=None, durable_alongside=None, durable_state=None):
    internal = durable_alongside is not None
    stage("inventory")
    before_containers, before_networks = ids("container"), ids("network")
    if not port_free() or not subnet_clear():
        raise RuntimeError("Initial port or subnet conflict")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((PUBLISH_HOST, PUBLISH_PORT))
        listener.listen(1)
        if port_free():
            raise RuntimeError("Occupied TCP socket missed")
    if not re.search(r"^Xray 26\.10\.31\b", run(str(core), "version"), re.M):
        raise RuntimeError("Unexpected core version")
    suffix = uuid4().hex
    tag = "wnt-xray-vm-lab:" + suffix
    network = "wnt-xray-" + suffix
    image = nid = None
    created = []
    try:
        stage("image")
        context = folder / "context"
        context.mkdir(mode=0o700)
        binary = context / "xray"
        binary.write_bytes(core.read_bytes())
        binary.chmod(0o555)
        (context / "Dockerfile").write_text(
            'FROM scratch\nCOPY xray /xray\nUSER 65532:65532\n'
            'ENTRYPOINT ["/xray"]\nCMD ["run","-config","/config.json"]\n', encoding="ascii")
        docker("build", "--network", "none", "--pull=false", "--label",
               LABEL + "=" + suffix, "--tag", tag, str(context), timeout=120)
        image = docker("image", "inspect", "--format", "{{.Id}}", tag)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise RuntimeError("Unexpected image ID")

        def create(name, *args, restart="no"):
            cid = docker("create", "--name", name, "--label", LABEL + "=" + suffix,
                         "--read-only", "--cap-drop", "ALL", "--security-opt",
                         "no-new-privileges", "--user", USER, "--pids-limit", "64",
                         "--memory", "256m", "--log-driver", "none", "--restart", restart,
                         *args, image)
            if not ID.fullmatch(cid):
                raise RuntimeError("Unexpected container ID")
            created.append(cid)
            return cid

        def remove(cid):
            row = inspect("container", cid)
            if row["Image"] != image or row["Config"]["Labels"].get(LABEL) != suffix:
                raise RuntimeError("Refusing unrelated container")
            docker("rm", "-f", cid)
            created.remove(cid)

        stage("conflict")
        reserved = create(network + "-reserved", "--publish", "127.0.0.1:443:18443/tcp")
        if port_free():
            raise RuntimeError("Stopped reservation missed")
        remove(reserved)
        sentinel = create(network + "-sentinel", "--network", "none")
        sentinel_before = inspect("container", sentinel)
        if not port_free() or not subnet_clear():
            raise RuntimeError("Inventory changed")
        stage("network")
        nid = docker("network", "create", *(("--internal",) if internal else ()),
                     "--subnet", BRIDGE, "--gateway", GATEWAY,
                     "--label", LABEL + "=" + suffix, network)
        if not ID.fullmatch(nid):
            raise RuntimeError("Invalid network ID")
        if inspect("network", nid)["Internal"] is not internal:
            raise RuntimeError("Unexpected Xray network mode")
        private, public = keypair(core)
        _, wrong_public = keypair(core)
        server, client = profile(private, public, secrets.token_hex(8), str(uuid4()))
        if internal:
            # Host-only lab client connects to the private bridge directly.
            # Preserve the original published-port test in the first exercise.
            endpoint = client["outbounds"][0]["settings"]["vnext"][0]
            endpoint["address"], endpoint["port"] = SERVER, CONTAINER_PORT
        path = config_file(folder, "server", server, 0o444)
        run(str(core), "run", "-test", "-config", str(path))
        nonce, body, hits = secrets.token_hex(24), secrets.token_hex(32).encode("ascii"), []
        with fixtures(folder, nonce, body, hits):
            stage("container")
            cid = create(network + "-server", "--network", network, "--ip", SERVER,
                         *( () if internal else ("--publish", "127.0.0.1:443:18443/tcp") ),
                         "--mount", f"type=bind,src={path},dst=/config.json,readonly",
                         restart="unless-stopped")
            row = inspect("container", cid)
            host, mounts = row["HostConfig"], row["Mounts"]
            binding = {"18443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "443"}]}
            if (row["Image"] != image or row["Config"]["User"] != USER
                    or host["Privileged"] or not host["ReadonlyRootfs"]
                    or host["CapAdd"] or host["CapDrop"] != ["ALL"] or host["Devices"]
                    or host["NetworkMode"] != network
                    or (host["PortBindings"] or {}) != ({} if internal else binding)
                    or host["PidsLimit"] != 64 or host["Memory"] != 256*1024*1024
                    or host["LogConfig"]["Type"] != "none"
                    or host["RestartPolicy"]["Name"] != "unless-stopped"
                    or not set(host["SecurityOpt"] or []).intersection(
                        {"no-new-privileges", "no-new-privileges:true"})
                    or len(mounts) != 1 or mounts[0]["Type"] != "bind"
                    or mounts[0]["RW"] or mounts[0]["Destination"] != "/config.json"
                    or mounts[0]["Source"] != str(path)):
                raise RuntimeError("Unexpected Xray container isolation")
            docker("start", cid)
            row = inspect("container", cid)
            pid = row["State"]["Pid"]
            if (not row["State"]["Running"] or type(pid) is not int or pid <= 1
                    or (row["NetworkSettings"]["Ports"] or {}) != ({} if internal else binding)
                    or os.stat(f"/proc/{pid}/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino):
                raise RuntimeError("Unexpected running container")
            # Docker internal network must establish isolation at startup.
            prefix = ("/usr/bin/nsenter", "-t", str(pid), "-n", "--", "/usr/sbin/ip")
            if not internal:
                run(*prefix, "route", "del", "default")
            if run(*prefix, "route", "show", "default") or run(*prefix, "-6", "route", "show", "default"):
                raise RuntimeError("Unexpected default route")
            alive = lambda: inspect("container", cid)["State"]["Running"]
            wait_listener(CONTAINER_PORT if internal else PUBLISH_PORT, alive,
                          SERVER if internal else PUBLISH_HOST)
            for name in ("valid", "wrong-user", "wrong-peer", "valid-after-negative"):
                stage(name)
                config = copy.deepcopy(client)
                outbound = config["outbounds"][0]
                if name == "wrong-user":
                    outbound["settings"]["vnext"][0]["users"][0]["id"] = str(uuid4())
                elif name == "wrong-peer":
                    outbound["streamSettings"]["realitySettings"]["publicKey"] = wrong_public
                client_path = config_file(folder, name, config)
                run(str(core), "run", "-test", "-config", str(client_path))
                before = len(hits)
                valid = name.startswith("valid")
                with process(core, client_path) as child:
                    wait_listener(SOCKS_PORT, lambda: child.poll() is None)
                    try:
                        response = request(nonce)
                    except OSError:
                        response = b""
                    if valid:
                        headers, sep, payload = response.partition(b"\r\n\r\n")
                        if not sep or not headers.startswith(b"HTTP/1.0 200 ") or payload != body:
                            raise RuntimeError("Authenticated data exchange failed")
                    elif body in response:
                        raise RuntimeError("Invalid identity reached sink")
                    if len(hits) != before + int(valid) or child.poll() is not None or not alive():
                        raise RuntimeError("Unexpected data path or process state")
                    if name == "valid-after-negative" and alongside is not None:
                        def health():
                            count = len(hits)
                            headers, sep, payload = request(nonce).partition(b"\r\n\r\n")
                            if (not sep or not headers.startswith(b"HTTP/1.0 200 ")
                                    or payload != body or len(hits) != count + 1
                                    or child.poll() is not None or not alive()):
                                raise RuntimeError("Concurrent Xray data path failed")
                        alongside(health)
            # The Xray binary is already the image entrypoint. Verify that
            # the same reviewed configuration is loaded automatically and
            # that Docker retains the restart policy across a restart.
            # Internal bridge recovery needs no namespace modification;
            # the original published-port exercise retains explicit isolation.
            # This is not yet a full VPS reboot recovery test.
            config_digest = hashlib.sha256(path.read_bytes()).digest()
            docker("restart", cid, timeout=60)
            restarted = inspect("container", cid)
            pid = restarted["State"]["Pid"]
            if (not restarted["State"]["Running"] or type(pid) is not int or pid <= 1
                    or restarted["Image"] != image
                    or (restarted["NetworkSettings"]["Ports"] or {}) != ({} if internal else binding)
                    or restarted["Mounts"] != mounts
                    or restarted["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
                    or hashlib.sha256(path.read_bytes()).digest() != config_digest
                    or os.stat(f"/proc/{pid}/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino):
                raise RuntimeError("Unexpected restarted Xray container")
            prefix = ("/usr/bin/nsenter", "-t", str(pid), "-n", "--", "/usr/sbin/ip")
            if not internal:
                run(*prefix, "route", "del", "default")
            if run(*prefix, "route", "show", "default") or run(*prefix, "-6", "route", "show", "default"):
                raise RuntimeError("Unexpected restarted default route")
            wait_listener(CONTAINER_PORT if internal else PUBLISH_PORT, alive,
                          SERVER if internal else PUBLISH_HOST)
            for name in ("valid", "wrong-user", "wrong-peer"):
                before = len(hits)
                valid = name == "valid"
                with process(core, folder / (name + ".json")) as child:
                    wait_listener(SOCKS_PORT, lambda: child.poll() is None)
                    try:
                        response = request(nonce)
                    except OSError:
                        response = b""
                    if valid:
                        headers, sep, payload = response.partition(b"\r\n\r\n")
                        if not sep or not headers.startswith(b"HTTP/1.0 200 ") or payload != body:
                            raise RuntimeError("Restarted authenticated data exchange failed")
                    elif body in response:
                        raise RuntimeError("Restarted invalid identity reached sink")
                    if len(hits) != before + int(valid) or child.poll() is not None or not alive():
                        raise RuntimeError("Unexpected restarted data path")
                    if valid and durable_alongside is not None:
                        def durable_health():
                            count = len(hits)
                            headers, sep, payload = request(nonce).partition(b"\r\n\r\n")
                            if (not sep or not headers.startswith(b"HTTP/1.0 200 ")
                                    or payload != body or len(hits) != count + 1
                                    or child.poll() is not None or not alive()):
                                raise RuntimeError("Durable Xray data path failed")
                        if durable_state is not None:
                            durable_state("xray", cid, path, None, None)
                        durable_alongside(durable_health)
                        durable_health()
            if inspect("container", sentinel) != sentinel_before:
                raise RuntimeError("Unrelated container changed")
    finally:
        stage("cleanup")
        failures = []
        for cid in reversed(created.copy()):
            try:
                remove(cid)
            except Exception:
                failures.append("container")
        if nid and ID.fullmatch(nid):
            try:
                if inspect("network", nid)["Labels"].get(LABEL) != suffix:
                    raise RuntimeError("Network ownership changed")
                docker("network", "rm", nid)
            except Exception:
                failures.append("network")
        if image and re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            try:
                if (docker("image", "inspect", "--format", "{{.Id}}", tag) != image
                        or docker("image", "inspect", "--format", '{{index .Config.Labels "wnt.xray.vm.lab"}}', tag) != suffix):
                    raise RuntimeError("Image ownership changed")
                docker("image", "rm", tag)
            except Exception:
                failures.append("image")
        if failures or ids("container") != before_containers or ids("network") != before_networks:
            raise RuntimeError("Resource cleanup failed")
    if not port_free(after_test=True):
        raise RuntimeError("TCP port not released")
    print("WNT_XRAY_DEPLOYMENT_OK", flush=True)


def main():
    import fcntl
    marker = Path("/etc/wnt-docker-bootstrap-lab")
    if (os.geteuid() != 0 or marker.is_symlink()
            or marker.read_text().strip() != "disposable-cloud-vm-v1"
            or run("/usr/bin/systemd-detect-virt") not in ("qemu", "kvm")):
        raise RuntimeError("Disposable VM required")
    os.umask(0o077)
    with open("/run/lock/wnt-vpn-deployment-lab.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="wnt-xray-vm-", dir="/var/tmp") as directory:
            folder = Path(directory)
            stage("binary-verify")
            core = folder / "xray"
            receive_core(core)
            deploy(folder, core)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Xray disposable deployment failed") from None
