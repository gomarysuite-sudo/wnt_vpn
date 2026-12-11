"""Disposable CI only. No public nodes, host network, or host AWG sockets."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from traffic import PARAMS

DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
HEX = re.compile(r"[0-9a-f]{64}")
LABEL = "wnt.awg.lab"
IFACE = "labawg0"


def run(*args, data=None, expected=(0,), timeout=30):
    result = subprocess.run([*DOCKER, *args], input=data, capture_output=True,
                            text=True, timeout=timeout, check=False)
    if result.returncode not in expected or len(result.stdout) > 65536:
        raise RuntimeError("AWG container laboratory command failed: " + args[0])
    return result.stdout.strip()


def inspect(cid):
    if not HEX.fullmatch(cid):
        raise RuntimeError("Unexpected container identity")
    return json.loads(run("inspect", cid))[0]


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_AWG_CONTAINER_LAB") != "1"
            or os.geteuid() == 0 or len(sys.argv) != 2):
        raise RuntimeError("Explicit disposable Linux CI laboratory required")
    if not stat.S_ISCHR(Path("/dev/net/tun").stat().st_mode):
        raise RuntimeError("TUN device required")
    source = Path(sys.argv[1]).resolve(strict=True)
    label = uuid4().hex
    tag = "wnt-awg-lab:" + label
    network = "wnt-awg-" + label
    network_id = None
    image_id = None
    created = []
    with tempfile.TemporaryDirectory(prefix="wnt-awg-build-") as directory:
        folder = Path(directory)
        for name in ("amneziawg-go", "awg"):
            path = source / name
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("Expected locally built binary")
            shutil.copyfile(path, folder / name)
            with (folder / name).open("rb") as stream:
                print(name + " SHA256:", hashlib.file_digest(stream, "sha256").hexdigest(),
                      flush=True)
        shutil.copyfile(Path(__file__).with_name("Dockerfile"), folder / "Dockerfile")
        try:
            run("pull", "docker.io/library/ubuntu:24.04", timeout=180)
            digests = json.loads(run("image", "inspect", "--format", "{{json .RepoDigests}}",
                                     "docker.io/library/ubuntu:24.04"))
            candidates = [x for x in digests if re.fullmatch(
                r"(?:docker.io/library/|library/)?ubuntu@sha256:[a-f0-9]{64}", x)]
            if len(candidates) != 1:
                raise RuntimeError("Official base digest unavailable")
            base = candidates[0]
            print("Resolved base:", base, flush=True)
            run("build", "--build-arg", "BASE_IMAGE=" + base, "--tag", tag,
                str(folder), timeout=600)
            image_id = run("image", "inspect", "--format", "{{.Id}}", tag)
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                raise RuntimeError("Unexpected image identity")
            print("Local image identity:", image_id, flush=True)
            network_id = run("network", "create", "--internal", "--subnet", "192.0.2.0/29",
                             "--label", LABEL + "=" + label, network)
            if not HEX.fullmatch(network_id):
                raise RuntimeError("Unexpected network identity")
            info = json.loads(run("network", "inspect", network_id))[0]
            if not info["Internal"] or info["Driver"] != "bridge" or info["EnableIPv6"]:
                raise RuntimeError("Unexpected laboratory network")
            for address in ("192.0.2.2", "192.0.2.3"):
                cid = run("create", "--label", LABEL + "=" + label, "--network", network,
                          "--ip", address, "--read-only", "--cap-drop", "ALL",
                          "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                          "--device", "/dev/net/tun:/dev/net/tun:rw",
                          "--security-opt", "no-new-privileges", "--user", "0:0",
                          "--tmpfs", "/run/amneziawg:rw,noexec,nosuid,nodev,size=1m,mode=0700",
                          "--pids-limit", "64", "--memory", "256m",
                          "--log-driver", "none", "--restart", "no", image_id)
                if not HEX.fullmatch(cid):
                    raise RuntimeError("Unexpected container identity")
                created.append(cid)
                info = inspect(cid)
                host = info["HostConfig"]
                # Docker API versions may return capability names with the
                # CAP_ prefix. Normalize that spelling, not the privilege set.
                caps = {cap.removeprefix("CAP_") for cap in host["CapAdd"] or []}
                checks = {
                    "image": info["Image"] == image_id,
                    "label": info["Config"]["Labels"].get(LABEL) == label,
                    "network": host["NetworkMode"] == network,
                    "privilege": not host["Privileged"],
                    "rootfs": host["ReadonlyRootfs"],
                    "published_ports": not host["PortBindings"],
                    "binds": not host["Binds"],
                    "capabilities_added": caps == {"NET_ADMIN", "NET_RAW"},
                    "capabilities_dropped": host["CapDrop"] == ["ALL"],
                    "pids": host["PidsLimit"] == 64,
                    "memory": host["Memory"] == 256 * 1024 * 1024,
                    "logging": host["LogConfig"]["Type"] == "none",
                    "no_new_privileges": bool(set(host["SecurityOpt"] or []).intersection(
                        {"no-new-privileges", "no-new-privileges:true"})),
                    "devices": host["Devices"] == [{"PathOnHost": "/dev/net/tun",
                        "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rw"}],
                    "tmpfs": set(host["Tmpfs"] or {}) == {"/run/amneziawg"},
                    "mounts": all(m["Type"] == "tmpfs" and m["Destination"] == "/run/amneziawg"
                                  for m in info["Mounts"]),
                }
                failed = [name for name, ok in checks.items() if not ok]
                if failed:
                    # Report only fixed field labels; no inspect dump or secrets.
                    raise RuntimeError("Unexpected container isolation: " + ", ".join(failed))
                run("start", cid)

            def inside(cid, *args, data=None, expected=(0,)):
                return run("exec", "-i", cid, *args, data=data, expected=expected)

            for cid in created:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if not inspect(cid)["State"]["Running"]:
                        raise RuntimeError("AmneziaWG container stopped")
                    if IFACE in inside(cid, "awg", "show", "interfaces").split():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("AmneziaWG readiness timeout")
                if inside(cid, "ip", "route", "show", "default") or inside(
                        cid, "ip", "-6", "route", "show", "default"):
                    raise RuntimeError("Default route refused")
                links = json.loads(inside(cid, "ip", "-j", "link", "show"))
                if {row["ifname"] for row in links} != {"lo", "eth0", IFACE}:
                    raise RuntimeError("Unexpected container interfaces")

            private = [inside(cid, "awg", "genkey") for cid in created]
            public = [inside(cid, "awg", "pubkey", data=key+"\n")
                      for cid, key in zip(created, private)]
            if public[0] == public[1]:
                raise RuntimeError("Duplicate peer keys")
            for index, cid in enumerate(created):
                other = 1-index
                config = "[Interface]\nPrivateKey = " + private[index] + "\nListenPort = 51821\n"
                config += "".join(f"{key} = {value}\n" for key, value in PARAMS.items())
                config += ("[Peer]\nPublicKey = " + public[other] +
                           f"\nAllowedIPs = 198.51.100.{other+1}/32\n"
                           f"Endpoint = 192.0.2.{other+2}:51821\n")
                inside(cid, "awg", "setconf", IFACE, "/dev/stdin", data=config)
                observed = inside(cid, "awg", "showconf", IFACE)
                for key, value in PARAMS.items():
                    if not re.search(r"^" + key + r"\s*=\s*" + value + r"$", observed, re.M):
                        raise RuntimeError("Missing laboratory AWG parameter: " + key)
                inside(cid, "ip", "addr", "add", f"198.51.100.{index+1}/30", "dev", IFACE)
                inside(cid, "ip", "link", "set", IFACE, "up")

            for index, cid in enumerate(created):
                other = 1-index
                target = f"198.51.100.{other+1}"
                if "dev " + IFACE not in inside(cid, "ip", "route", "get", target):
                    raise RuntimeError("Unexpected data path")
                inside(cid, "ping", "-n", "-I", IFACE, "-c", "3", "-W", "3", target)
                hand = inside(cid, "awg", "show", IFACE, "latest-handshakes").split()
                transfer = inside(cid, "awg", "show", IFACE, "transfer").split()
                if (len(hand) != 2 or hand[0] != public[other] or int(hand[1]) <= 0
                        or len(transfer) != 3 or transfer[0] != public[other]
                        or min(int(transfer[1]), int(transfer[2])) <= 0):
                    raise RuntimeError("Missing authenticated traffic evidence")

            inside(created[0], "awg", "set", IFACE, "peer", public[1], "remove")
            if inside(created[0], "awg", "show", IFACE, "peers"):
                raise RuntimeError("Removed peer still present")
            inside(created[1], "ping", "-n", "-c", "1", "-W", "2", "192.0.2.2")
            inside(created[1], "ping", "-n", "-I", IFACE, "-c", "1", "-W", "2",
                   "198.51.100.1", expected=(1, 2))
            if not all(inspect(cid)["State"]["Running"] for cid in created):
                raise RuntimeError("Engine stopped unexpectedly")
            print("AmneziaWG container traffic and peer removal verified.", flush=True)
        finally:
            failures = []
            for cid in reversed(created):
                try:
                    info = inspect(cid)
                    if info["Config"]["Labels"].get(LABEL) != label or info["Image"] != image_id:
                        raise RuntimeError("Unrelated container")
                    run("rm", "-f", cid)
                except Exception:
                    failures.append("container")
            if network_id and HEX.fullmatch(network_id):
                try:
                    run("network", "rm", network_id)
                except Exception:
                    failures.append("network")
            if image_id and re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                try:
                    run("image", "rm", tag)
                except Exception:
                    failures.append("image")
            if failures:
                raise RuntimeError("Laboratory cleanup failed")


if __name__ == "__main__":
    main()
