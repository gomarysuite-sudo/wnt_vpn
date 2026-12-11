"""Hosted Linux CI only. No public endpoints, host mounts or published ports."""
import json
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

DOCKER = "/usr/bin/docker"


def run(*args, data=None, timeout=30, expected=(0,)):
    result = subprocess.run([DOCKER, *args], input=data, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, check=False)
    if result.returncode not in expected:
        # Never print command output or key-bearing input.
        raise RuntimeError("Docker laboratory step failed: " + args[0])
    return result.stdout.strip()


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_DOCKER_LAB") != "1"):
        raise RuntimeError("Explicit disposable Linux CI laboratory required")
    suffix = uuid4().hex[:12]
    image = "wnt-wg-lab:" + suffix
    network = "wnt-lab-" + suffix
    names = [network + "-a", network + "-b"]
    created = []
    network_id = None
    image_built = False
    try:
        # Use the official image and resolve the exact digest for this run.
        run("pull", "docker.io/library/ubuntu:24.04", timeout=180)
        digests = json.loads(run("image", "inspect", "--format", "{{json .RepoDigests}}",
                                 "docker.io/library/ubuntu:24.04"))
        candidates = [x for x in digests if re.fullmatch(
            r"(?:docker.io/library/|library/)?ubuntu@sha256:[a-f0-9]{64}", x)]
        if len(candidates) != 1:
            raise RuntimeError("Official base image digest unavailable")
        base = candidates[0]
        print("Resolved laboratory base:", base, flush=True)
        run("build", "--build-arg", "BASE_IMAGE=" + base, "--tag", image,
            str(Path(__file__).resolve().parent), timeout=600)
        image_built = True
        print("Laboratory image:", run("image", "inspect", "--format", "{{.Id}}", image), flush=True)
        network_id = run("network", "create", "--internal", "--subnet", "192.0.2.0/29",
                         "--label", "wnt.lab=" + suffix, network)
        if not re.fullmatch(r"[a-f0-9]{64}", network_id):
            raise RuntimeError("Unexpected network identity")
        for name, address in zip(names, ("192.0.2.2", "192.0.2.3")):
            cid = run("create", "--name", name, "--label", "wnt.lab=" + suffix,
                      "--network", network, "--ip", address,
                      "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                      "--security-opt", "no-new-privileges", "--read-only",
                      "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
                      "--pids-limit", "64", "--memory", "256m", image)
            if not re.fullmatch(r"[a-f0-9]{64}", cid):
                raise RuntimeError("Unexpected container identity")
            created.append(cid)
            run("start", cid)

        def exec_in(cid, *args, data=None, expected=(0,)):
            return run("exec", "-i", cid, *args, data=data, expected=expected)

        for cid in created:
            info = json.loads(run("inspect", cid))[0]
            if (info["HostConfig"]["Privileged"] or info["HostConfig"]["PortBindings"]
                    or any(m.get("Type") != "tmpfs" or m.get("Destination") != "/tmp"
                           for m in info["Mounts"])
                    or not info["HostConfig"]["ReadonlyRootfs"]
                    or info["HostConfig"]["NetworkMode"] != network):
                raise RuntimeError("Unexpected container isolation")
            if exec_in(cid, "ip", "route", "show", "default") or exec_in(cid, "ip", "-6", "route", "show", "default"):
                raise RuntimeError("External default route is forbidden")

        private = [exec_in(cid, "wg", "genkey") for cid in created]
        public = [exec_in(cid, "wg", "pubkey", data=key + "\n") for cid, key in zip(created, private)]
        for index, cid in enumerate(created):
            other = 1 - index
            exec_in(cid, "ip", "link", "add", "labwg0", "type", "wireguard")
            config = (
                "[Interface]\nPrivateKey = " + private[index] +
                "\nListenPort = 51820\n[Peer]\nPublicKey = " + public[other] +
                "\nAllowedIPs = 198.51.100." + str(other + 1) + "/32" +
                "\nEndpoint = 192.0.2." + str(other + 2) + ":51820\n"
            )
            exec_in(cid, "wg", "setconf", "labwg0", "/dev/stdin", data=config)
            exec_in(cid, "ip", "addr", "add", "198.51.100." + str(index + 1) + "/30", "dev", "labwg0")
            exec_in(cid, "ip", "link", "set", "labwg0", "up")
        for index, cid in enumerate(created):
            exec_in(cid, "ping", "-n", "-c", "3", "-W", "3", "198.51.100." + str(2 - index))
            handshake = exec_in(cid, "wg", "show", "labwg0", "latest-handshakes").split()
            transfer = exec_in(cid, "wg", "show", "labwg0", "transfer").split()
            if (len(handshake) != 2 or handshake[0] != public[1 - index] or int(handshake[1]) <= 0
                    or len(transfer) != 3 or transfer[0] != public[1 - index]
                    or min(int(transfer[1]), int(transfer[2])) <= 0):
                raise RuntimeError("No verified encrypted traffic")
        # Remove only the test peer, not any host configuration.
        exec_in(created[0], "wg", "set", "labwg0", "peer", public[1], "remove")
        if exec_in(created[0], "wg", "show", "labwg0", "peers"):
            raise RuntimeError("Removed peer still present")
        exec_in(created[1], "ping", "-n", "-c", "1", "-W", "2", "192.0.2.2")
        exec_in(created[1], "ping", "-n", "-c", "1", "-W", "2", "198.51.100.1", expected=(1, 2))
        print("Two isolated Docker WireGuard peers exchanged traffic; revocation stopped it.", flush=True)
    finally:
        # Only IDs created by this invocation. Never prune the Docker host.
        failures = []
        for cid in reversed(created):
            try:
                run("rm", "-f", cid)
            except Exception:
                failures.append("container")
        if network_id and re.fullmatch(r"[a-f0-9]{64}", network_id):
            try:
                run("network", "rm", network_id)
            except Exception:
                failures.append("network")
        if image_built:
            try:
                run("image", "rm", image)
            except Exception:
                failures.append("image")
        if failures:
            raise RuntimeError("Laboratory cleanup failed")


if __name__ == "__main__":
    main()
