"""Disposable Linux CI only: no published ports or external networking."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from config_check import HOST, SERVER_PORT, pair
from fetch_core import extract, VERSION

DOCKER = "/usr/bin/docker"
HEX = re.compile(r"[0-9a-f]{64}")
USER = "65532:65532"


def run(*args, expected=(0,), timeout=30):
    result = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    if result.returncode not in expected or len(result.stdout) + len(result.stderr) > 65536:
        raise RuntimeError("Container laboratory command failed: " + args[0])
    return result.stdout.decode("utf-8").strip()


def docker(*args, **kwargs):
    return run(DOCKER, *args, **kwargs)


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_XRAY_CONTAINER_LAB") != "1"
            or os.geteuid() == 0 or len(sys.argv) != 2):
        raise RuntimeError("Explicit disposable Linux CI laboratory required")
    archive = Path(sys.argv[1]).resolve(strict=True)
    tag = "wnt-xray-lab:" + uuid4().hex
    created = []
    image_id = None
    with tempfile.TemporaryDirectory(prefix="wnt-xray-image-") as directory:
        folder = Path(directory)
        context = folder / "context"
        context.mkdir(mode=0o700)
        extract(archive, context / "xray")
        shutil.copyfile(Path(__file__).with_name("Dockerfile"), context / "Dockerfile")
        with (context / "xray").open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        try:
            docker("build", "--network", "none", "--pull=false", "--tag", tag,
                   str(context), timeout=120)
            image_id = docker("image", "inspect", "--format", "{{.Id}}", tag)
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                raise RuntimeError("Invalid image identity")
            metadata = json.loads(docker("image", "inspect", image_id))[0]
            if (metadata["Config"]["User"] != USER
                    or metadata["Config"]["Entrypoint"] != ["/xray"]
                    or metadata["Config"].get("Volumes")
                    or metadata["Config"].get("ExposedPorts")):
                raise RuntimeError("Unexpected image metadata")
            print("Verified executable SHA256:", digest, flush=True)
            print("Local image identity:", image_id, flush=True)

            def create(args, config=None):
                options = ["create", "--network", "none", "--read-only",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                           "--user", USER, "--pids-limit", "64", "--memory", "256m",
                           "--log-driver", "none", "--restart", "no"]
                if config is not None:
                    options += ["--mount", f"type=bind,src={config},dst=/config.json,readonly"]
                cid = docker(*options, image_id, *args)
                if not HEX.fullmatch(cid):
                    raise RuntimeError("Invalid container identity")
                created.append(cid)
                info = json.loads(docker("inspect", cid))[0]
                host = info["HostConfig"]
                mounts = info["Mounts"]
                if (host["NetworkMode"] != "none" or host["Privileged"]
                        or not host["ReadonlyRootfs"] or host["PortBindings"]
                        or host["CapAdd"] or host["CapDrop"] != ["ALL"]
                        or not set(host["SecurityOpt"] or []).intersection(
                            {"no-new-privileges", "no-new-privileges:true"})
                        or info["Config"]["User"] != USER
                        or host["PidsLimit"] != 64 or host["Memory"] != 256 * 1024 * 1024
                        or host["LogConfig"]["Type"] != "none"):

                    raise RuntimeError("Container isolation mismatch")
                if config is None and mounts:
                    raise RuntimeError("Unexpected container mount")
                if config is not None and (len(mounts) != 1
                        or mounts[0]["Type"] != "bind" or mounts[0]["RW"]
                        or mounts[0]["Destination"] != "/config.json"
                        or mounts[0]["Source"] != str(config)):
                    raise RuntimeError("Unexpected configuration mount")
                return cid

            def one_shot(args, config=None, success=True):
                cid = create(args, config)
                # docker start -a forwards the process exit code. Verify it
                # independently from the recorded container state.
                output = docker("start", "-a", cid, expected=tuple(range(0, 126)))
                state = json.loads(docker("inspect", cid))[0]["State"]
                if state["Running"] or state.get("OOMKilled") or state.get("Error"):
                    raise RuntimeError("Unexpected one-shot process state")
                if (state["ExitCode"] == 0) != success:
                    raise RuntimeError("Unexpected configuration validation result")
                return output

            version = one_shot(["version"])
            if not re.search(r"^Xray " + re.escape(VERSION) + r"\b", version, re.M):
                raise RuntimeError("Unexpected container core version")
            keys = one_shot(["x25519"])
            private = re.findall(r"^PrivateKey: ([A-Za-z0-9_-]{43})$", keys, re.M)
            public = re.findall(r"^Password \(PublicKey\): ([A-Za-z0-9_-]{43})$", keys, re.M)
            if len(private) != 1 or len(public) != 1 or private[0] == public[0]:
                raise RuntimeError("Unexpected ephemeral key generation output")
            server, _ = pair(private[0], public[0], secrets.token_hex(8),
                             str(uuid4()), "raw", "xtls-rprx-vision")
            # Namespace has no external route. Default blackhole outbound.
            config = folder / "server.json"
            config.write_text(json.dumps(server), encoding="utf-8")
            # Private 0700 parent; bind only the single fixture file into
            # the non-root container. The image never contains this key.
            config.chmod(0o444)
            one_shot(["run", "-test", "-config", "/config.json"], config)
            bad = folder / "invalid.json"
            bad.write_text("{", encoding="ascii")
            bad.chmod(0o444)
            one_shot(["run", "-test", "-config", "/config.json"], bad, success=False)

            cid = create([], config)

            def verify_running():
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    info = json.loads(docker("inspect", cid))[0]
                    state = info["State"]
                    if not state["Running"] or state["Pid"] <= 1:
                        raise RuntimeError("Xray container exited")
                    pid = str(state["Pid"])
                    host_namespace = os.stat("/proc/self/ns/net").st_ino
                    target_namespace = run("/usr/bin/sudo", "-n", "/usr/bin/stat",
                                           "-Lc", "%i", f"/proc/{pid}/ns/net")
                    if not target_namespace.isdecimal() or int(target_namespace) == host_namespace:
                        raise RuntimeError("Host network namespace refused")
                    prefix = ("/usr/bin/sudo", "-n", "/usr/bin/nsenter", "-t", pid, "-n", "--")
                    links = json.loads(run(*prefix, "/usr/sbin/ip", "-j", "link", "show"))
                    if len(links) != 1 or links[0]["ifname"] != "lo":
                        raise RuntimeError("Container has unexpected network interfaces")
                    for args in (("route", "show", "default"), ("-6", "route", "show", "default")):
                        if run(*prefix, "/usr/sbin/ip", *args):
                            raise RuntimeError("Unexpected default route")
                    listeners = run(*prefix, "/usr/bin/ss", "-H", "-ltn")
                    bound = [line.split()[3] for line in listeners.splitlines() if line.strip()]
                    if f"{HOST}:{SERVER_PORT}" in bound:
                        if bound != [f"{HOST}:{SERVER_PORT}"]:
                            raise RuntimeError("Unexpected TCP listeners")
                        return
                    time.sleep(0.1)
                raise RuntimeError("Xray container listener readiness timeout")

            docker("start", cid)
            verify_running()
            docker("stop", "--time", "3", cid)
            if json.loads(docker("inspect", cid))[0]["State"]["Running"]:
                raise RuntimeError("Container stop failed")
            docker("start", cid)
            verify_running()
            print("Restricted Xray container validated, started, stopped and restarted.", flush=True)
        finally:
            failures = []
            for cid in reversed(created):
                try:
                    docker("rm", "-f", cid)
                except Exception:
                    failures.append("container")
            if image_id is not None:
                try:
                    docker("image", "rm", tag)
                except Exception:
                    failures.append("image")
            if failures:
                raise RuntimeError("Laboratory cleanup failed")


if __name__ == "__main__":
    main()
