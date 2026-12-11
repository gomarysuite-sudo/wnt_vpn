"""Disposable CI only. No kernel module installation or external endpoints."""
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time

IP = "/usr/sbin/ip"
PING = "/usr/bin/ping"
UNSHARE = "/usr/bin/unshare"
NSENTER = "/usr/bin/nsenter"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LOG_LEVEL": "silent"}
IFACES = ("labawg0", "labawg1")
SOCKETS = Path("/run/amneziawg")
# Fixed non-default protocol parameters solely for interoperability testing.
# No production settings or disabling of cookie/flood protections.
PARAMS = {"H1": "101", "H2": "102", "H3": "103", "H4": "104",
          "S1": "16", "S2": "24"}


def run(*args, prefix=(), data=None, expected=(0,), timeout=15):
    result = subprocess.run([*prefix, *args], input=data, capture_output=True,
                            text=True, timeout=timeout, check=False, env=ENV)
    if result.returncode not in expected or len(result.stdout) > 65536:
        raise RuntimeError("AmneziaWG laboratory step failed: " + Path(args[0]).name
                           + " " + args[1])
    return result.stdout.strip()


def require_namespace(host_net, host_mount):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("WNT_AWG_LAB") != "1" or os.geteuid() != 0
            or not host_net.isdecimal() or not host_mount.isdecimal()
            or os.stat("/proc/self/ns/net").st_ino == int(host_net)
            or os.stat("/proc/self/ns/mnt").st_ino == int(host_mount)):
        raise RuntimeError("Disposable network and mount namespaces required")
    # /run must be an isolated tmpfs, not the host's runtime directory.
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    if not any(row.split()[4] == "/run" and row.split(" - ")[1].startswith("tmpfs ")
               for row in mounts):
        raise RuntimeError("Private runtime filesystem required")
    if SOCKETS.exists():
        raise RuntimeError("AmneziaWG socket directory already exists")
    links = json.loads(run(IP, "-j", "link", "show"))
    if len(links) != 1 or links[0]["ifname"] != "lo":
        raise RuntimeError("Network namespace not empty")
    if run(IP, "route", "show", "default") or run(IP, "-6", "route", "show", "default"):
        raise RuntimeError("Default route refused")


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)


def main():
    if len(sys.argv) != 5:
        raise RuntimeError("Expected locally built engine/tools and host namespace identities")
    engine, awg = (str(Path(value).resolve(strict=True)) for value in sys.argv[1:3])
    require_namespace(*sys.argv[3:])
    if Path(engine).name != "amneziawg-go" or Path(awg).name != "awg":
        raise RuntimeError("Unexpected local binary names")
    if not Path("/dev/net/tun").is_char_device():
        raise RuntimeError("TUN device required")
    SOCKETS.mkdir(mode=0o700)
    child = subprocess.Popen([UNSHARE, "--net", "--", sys.executable, "-c",
        "import sys; print('ready', flush=True); sys.stdin.buffer.read()"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    daemons = []
    try:
        readable, _, _ = select.select([child.stdout], [], [], 5)
        if not readable or child.stdout.readline() != b"ready\n":
            raise RuntimeError("Cannot create isolated peer namespace")
        if os.stat(f"/proc/{child.pid}/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise RuntimeError("Peer namespace not isolated")
        peer = (NSENTER, "-t", str(child.pid), "-n", "--")
        links = json.loads(run(IP, "-j", "link", "show", prefix=peer))
        if len(links) != 1 or links[0]["ifname"] != "lo":
            raise RuntimeError("Peer namespace not empty")
        prefixes = ((), peer)
        for prefix in prefixes:
            run(IP, "link", "set", "lo", "up", prefix=prefix)
        run(IP, "link", "add", "labunder0", "type", "veth", "peer", "name", "labunder1")
        run(IP, "link", "set", "labunder1", "netns", str(child.pid))
        for index, prefix in enumerate(prefixes):
            under = "labunder" + str(index)
            run(IP, "addr", "add", f"192.0.2.{index+1}/30", "dev", under, prefix=prefix)
            run(IP, "link", "set", under, "up", prefix=prefix)
            if run(IP, "route", "show", "default", prefix=prefix) or run(
                    IP, "-6", "route", "show", "default", prefix=prefix):
                raise RuntimeError("Unexpected external route")

        private = [run(awg, "genkey") for _ in prefixes]
        public = [run(awg, "pubkey", data=key+"\n") for key in private]
        if public[0] == public[1]:
            raise RuntimeError("Unexpected duplicate peer key")
        for index, prefix in enumerate(prefixes):
            iface = IFACES[index]
            daemon = subprocess.Popen([*prefix, engine, "-f", iface],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env=ENV)
            daemons.append(daemon)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if daemon.poll() is not None:
                    raise RuntimeError("AmneziaWG engine exited")
                path = SOCKETS / (iface + ".sock")
                if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("AmneziaWG control socket timeout")
            other = 1-index
            config = "[Interface]\nPrivateKey = " + private[index] + "\nListenPort = 51821\n"
            config += "".join(f"{key} = {value}\n" for key,value in PARAMS.items())
            config += ("[Peer]\nPublicKey = " + public[other] +
                       f"\nAllowedIPs = 198.51.100.{other+1}/32\n"
                       f"Endpoint = 192.0.2.{other+1}:51821\n")
            run(awg, "setconf", iface, "/dev/stdin", data=config, prefix=prefix)
            observed = run(awg, "showconf", iface, prefix=prefix)
            for key, value in PARAMS.items():
                if not re.search(r"^" + key + r"\s*=\s*" + value + r"$", observed, re.M):
                    raise RuntimeError("Non-default laboratory protocol parameter not observed: " + key)
            run(IP, "addr", "add", f"198.51.100.{index+1}/30", "dev", iface, prefix=prefix)
            run(IP, "link", "set", iface, "up", prefix=prefix)

        for index, prefix in enumerate(prefixes):
            other = 1-index
            iface = IFACES[index]
            destination = f"198.51.100.{other+1}"
            if "dev " + iface not in run(IP, "route", "get", destination, prefix=prefix):
                raise RuntimeError("Unexpected data path")
            run(PING, "-n", "-I", iface, "-c", "3", "-W", "3", destination, prefix=prefix)
            handshake = run(awg, "show", iface, "latest-handshakes", prefix=prefix).split()
            transfer = run(awg, "show", iface, "transfer", prefix=prefix).split()
            if (len(handshake) != 2 or handshake[0] != public[other] or int(handshake[1]) <= 0
                    or len(transfer) != 3 or transfer[0] != public[other]
                    or min(int(transfer[1]), int(transfer[2])) <= 0):
                raise RuntimeError("Missing authenticated traffic evidence")

        run(awg, "set", IFACES[0], "peer", public[1], "remove")
        if run(awg, "show", IFACES[0], "peers"):
            raise RuntimeError("Removed peer still present")
        run(PING, "-n", "-c", "1", "-W", "2", "192.0.2.1", prefix=peer)
        run(PING, "-n", "-I", IFACES[1], "-c", "1", "-W", "2", "198.51.100.1",
            prefix=peer, expected=(1, 2))
        if any(daemon.poll() is not None for daemon in daemons):
            raise RuntimeError("Engine stopped unexpectedly")
        print("Actual isolated AmneziaWG userspace traffic and peer removal verified.", flush=True)
    finally:
        for daemon in reversed(daemons):
            stop(daemon)
        if child.stdin:
            child.stdin.close()
        stop(child)
        if child.stdout:
            child.stdout.close()


if __name__ == "__main__":
    main()
