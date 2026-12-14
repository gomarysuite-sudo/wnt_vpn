"""Disposable CI only. No public target, production credential or system proxy."""
import copy
from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import re
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

from config_check import (
    ENV, HOST, SERVER_PORT, SOCKS_PORT, TARGET_PORT, SERVER_NAME,
    command, keypair, pair, require_isolated,
)

DATA_PORT = 19090
MAX_REPLY = 4096


@contextmanager
def process(args):
    with subprocess.Popen(args, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


def wait_listener(child, port):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError("Laboratory process exited before readiness")
        try:
            with socket.create_connection((HOST, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Laboratory listener timeout")


def write_config(folder, name, config):
    path = folder / (name + ".json")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(config, file)
    return str(path)


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Unexpected local proxy EOF")
        data.extend(chunk)
    return bytes(data)


@contextmanager
def cover_fixture(cert, key):
    # REALITY's upstream detector starts six concurrent TLS connections
    # (three ALPN variants, two probes each). A single-connection openssl
    # s_server can serialize them and stall the actual client handshake.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert), str(key))
    context.set_alpn_protocols(["h2", "http/1.1"])

    class CoverHandler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(8)
            try:
                with context.wrap_socket(self.request, server_side=True) as tls:
                    # No protected data or externally supplied destination.
                    # Detector connections may abort before completing TLS.
                    tls.recv(4096)
            except OSError:
                pass

    class CoverServer(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with CoverServer((HOST, TARGET_PORT), CoverHandler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join(timeout=3)
            if worker.is_alive():
                raise RuntimeError("Local cover fixture failed to stop")


def request(nonce, *, handshake=None):
    # SOCKS5 CONNECT is fixed to our local HTTP sink, never caller supplied.
    with socket.create_connection((HOST, SOCKS_PORT), timeout=3) as sock:
        sock.settimeout(20)
        sock.sendall(b"\x05\x01\x00")
        if exact(sock, 2) != b"\x05\x00":
            raise ConnectionError("Local SOCKS greeting rejected")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) +
                     struct.pack("!H", DATA_PORT))
        head = exact(sock, 4)
        if head[:3] != b"\x05\x00\x00":
            raise ConnectionError("Local SOCKS connect rejected")
        if head[3] == 1:
            exact(sock, 4)
        elif head[3] == 4:
            exact(sock, 16)
        elif head[3] == 3:
            exact(sock, exact(sock, 1)[0])
        else:
            raise ConnectionError("Unexpected local SOCKS address type")
        exact(sock, 2)
        if handshake is not None:
            sock.sendall(handshake)
            return exact(sock, len(handshake))
        sock.sendall(("GET /" + nonce + " HTTP/1.1\r\nHost: wnt-lab.invalid\r\n"
                      "Connection: close\r\n\r\n").encode("ascii"))
        reply = bytearray()
        deadline = time.monotonic() + 20
        while len(reply) <= MAX_REPLY:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Local data response timeout")
            sock.settimeout(remaining)
            part = sock.recv(1024)
            if not part:
                break
            reply.extend(part)
            headers, sep, payload = reply.partition(b"\r\n\r\n")
            if sep:
                lengths = re.findall(rb"(?im)^Content-Length: ([0-9]{1,4})\r?$", headers)
                if len(lengths) != 1 or int(lengths[0]) > MAX_REPLY:
                    raise RuntimeError("Invalid local HTTP response framing")
                if len(payload) >= int(lengths[0]):
                    break
        if len(reply) > MAX_REPLY:
            raise RuntimeError("Unexpected local data response size")
        return bytes(reply)


def run_traffic(core, *, process_factory=process):
    require_isolated()
    core = str(Path(core).resolve(strict=True))
    nonce = secrets.token_hex(24)
    body = secrets.token_hex(32).encode("ascii")
    hits = []
    p2p_hits = []
    connections = []
    handshake = b"\x13BitTorrent protocol" + bytes(8) + secrets.token_bytes(40)
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle(self):
            # One synthetic BitTorrent peer handshake on the SAME fixed
            # destination as HTTP: port blocking alone cannot pass this test.
            self.connection.settimeout(8)
            try:
                first = self.connection.recv(1, socket.MSG_PEEK)
                if first == b"\x13":
                    with lock:
                        p2p_hits.append(1)
                    data = exact(self.connection, 68)
                    if data == handshake:
                        self.connection.sendall(data)
                    return
            except OSError:
                return
            super().handle()

        def do_GET(self):
            with lock:
                hits.append(self.path)
            if self.path != "/" + nonce:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Sink(http.server.ThreadingHTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            with lock:
                connections.append(1)
            return connection, address

    private, public = keypair(core)
    _, wrong_public = keypair(core)
    short_id, user_id = secrets.token_hex(8), str(uuid4())
    server, client = pair(private, public, short_id, user_id, "raw", "xtls-rprx-vision")
    # Default deny; the server can only forward TCP to the fixed HTTP sink.
    # Xray v26.10.31 Freedom also blocks private IPs for VLESS by default.
    # Allow exactly this disposable loopback sink at the final outbound;
    # never disable the default private-network protection globally.
    server["outbounds"] = [{"protocol": "blackhole", "tag": "deny"},
                           {"protocol": "freedom", "tag": "sink",
                            "settings": {"finalRules": [
                                {"action": "allow", "network": "tcp",
                                 "ip": [HOST + "/32"], "port": str(DATA_PORT)},
                                {"action": "block"}
                            ]}}]
    server["routing"] = {"rules": [{"type": "field", "ip": [HOST + "/32"],
                                    "port": str(DATA_PORT), "network": "tcp",
                                    "outboundTag": "sink"}]}
    with tempfile.TemporaryDirectory(prefix="wnt-xray-traffic-") as directory:
        folder = Path(directory)
        cert, key = folder / "cover.crt", folder / "cover.key"
        result = command(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-days", "1", "-subj", "/CN=" + SERVER_NAME,
            "-addext", "subjectAltName=DNS:" + SERVER_NAME,
            "-keyout", str(key), "-out", str(cert)])
        if result.returncode:
            raise RuntimeError("Local TLS fixture certificate generation failed")
        server_path = write_config(folder, "server", server)
        with Sink((HOST, DATA_PORT), Handler) as sink:
            worker = threading.Thread(target=sink.serve_forever, daemon=True)
            worker.start()
            try:
                with cover_fixture(cert, key):
                    # Prove the local cover TLS target is ready and verifies
                    # against its disposable trust anchor.
                    ctx = ssl.create_default_context(cafile=str(cert))
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                    ctx.set_alpn_protocols(["h2", "http/1.1"])
                    with socket.create_connection((HOST, TARGET_PORT), timeout=3) as raw:
                        with ctx.wrap_socket(raw, server_hostname=SERVER_NAME) as tls:
                            if tls.version() != "TLSv1.3":
                                raise RuntimeError("Local TLS fixture negotiation failed")
                    with process_factory([core, "run", "-config", server_path]) as server_child:
                        wait_listener(server_child, SERVER_PORT)
                        for name, config, valid in (
                            ("valid", client, True),
                            ("wrong-user", copy.deepcopy(client), False),
                            ("wrong-peer", copy.deepcopy(client), False),
                            ("valid-after-negative", copy.deepcopy(client), True),
                        ):
                            outbound = config["outbounds"][0]
                            if name == "wrong-user":
                                outbound["settings"]["vnext"][0]["users"][0]["id"] = str(uuid4())
                            if name == "wrong-peer":
                                outbound["streamSettings"]["realitySettings"]["publicKey"] = wrong_public
                            path = write_config(folder, name, config)
                            with lock:
                                before = len(hits)
                            with process_factory([core, "run", "-config", path]) as client_child:
                                wait_listener(client_child, SOCKS_PORT)
                                try:
                                    response = request(nonce)
                                except (OSError, EOFError) as error:
                                    print("Local probe outcome:", name, type(error).__name__, flush=True)
                                    response = b""
                                if valid:
                                    headers, sep, payload = response.partition(b"\r\n\r\n")
                                    if not sep or not headers.startswith(b"HTTP/1.0 200 ") or payload != body:
                                        with lock:
                                            count = len(hits) - before
                                        raise RuntimeError(f"REALITY Vision data exchange failed: "
                                                           f"response_bytes={len(response)}, sink_hits={count}")
                                elif body in response:
                                    raise RuntimeError("Invalid identity reached protected data")
                                if client_child.poll() is not None or server_child.poll() is not None:
                                    raise RuntimeError("Core process failed during probe")
                            with lock:
                                if len(hits) != before + int(valid):
                                    raise RuntimeError("Unexpected protected HTTP sink access: " + name)
                            print("Local REALITY Vision case:", name, "passed", flush=True)
                    # Use exactly the policy fields generated by the VPS
                    # profile, keeping this loopback lab's fixed destinations.
                    from vps_profile import profile
                    policy, _ = profile(private, public, short_id, user_id, block_p2p=True)
                    blocked = copy.deepcopy(server)
                    blocked["inbounds"][0]["sniffing"] = policy["inbounds"][0]["sniffing"]
                    blocked["routing"]["rules"].insert(0, policy["routing"]["rules"][0])
                    blocked_path = write_config(folder, "p2p-blocked", blocked)
                    client_path = str(folder / "valid.json")
                    for name, config_path, permitted in (
                        ("allow", server_path, True),
                        ("block", blocked_path, False),
                        ("allow-again", server_path, True),
                    ):
                        with process_factory([core, "run", "-config", config_path]) as server_child:
                            wait_listener(server_child, SERVER_PORT)
                            with process_factory([core, "run", "-config", client_path]) as client_child:
                                wait_listener(client_child, SOCKS_PORT)
                                with lock:
                                    before = len(p2p_hits)
                                    connections_before = len(connections)
                                try:
                                    response = request(nonce, handshake=handshake)
                                except OSError:
                                    response = b""
                                if permitted and response != handshake:
                                    raise RuntimeError("Permitted P2P handshake failed")
                                if not permitted and response:
                                    raise RuntimeError("Blocked P2P returned data")
                                with lock:
                                    if len(p2p_hits) != before + int(permitted):
                                        raise RuntimeError("Unexpected P2P sink access")
                                headers, sep, payload = request(nonce).partition(b"\r\n\r\n")
                                if not sep or not headers.startswith(b"HTTP/1.0 200 ") or payload != body:
                                    raise RuntimeError("HTTP regression under P2P policy")
                                # The subsequent successful HTTP request also
                                # flushes the sink accept queue. Reject even a
                                # partial or empty forwarded P2P connection.
                                with lock:
                                    if len(connections) != connections_before + int(permitted) + 1:
                                        raise RuntimeError("Unexpected forwarded connection under P2P policy")
                                    if len(p2p_hits) != before + int(permitted):
                                        raise RuntimeError("Late P2P sink access")
                                if server_child.poll() is not None or client_child.poll() is not None:
                                    raise RuntimeError("Core process failed during P2P probe")
                                print("Local P2P policy case:", name, "passed", flush=True)
            finally:
                sink.shutdown()
                worker.join(timeout=3)
                if worker.is_alive():
                    raise RuntimeError("Local HTTP fixture failed to stop")
    require_isolated()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise RuntimeError("Expected verified Xray executable")
    run_traffic(sys.argv[1])
