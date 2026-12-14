"""Hosted CI only: two Xray processes in separate restricted containers.

The containers share an isolated network-none namespace. The host test
harness joins that namespace solely to run the existing local fixtures.
No Docker socket or harness is mounted in any container.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from uuid import uuid4

from config_check import HOST, require_isolated
from container_check import USER
from fetch_core import extract
from traffic_check import run_traffic

DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
HEX = re.compile(r"[a-f0-9]{64}")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}")
LABEL = "wnt.xray.traffic"


def docker(*args, timeout=30):
    result = subprocess.run([*DOCKER, *args], capture_output=True,
                            timeout=timeout, check=False)
    if result.returncode or len(result.stdout) + len(result.stderr) > 65536:
        raise RuntimeError("Docker traffic lab command failed: " + args[0])
    return result.stdout.decode("utf-8").strip()


def inspect(cid):
    if not HEX.fullmatch(cid):
        raise RuntimeError("Invalid container identity")
    return json.loads(docker("inspect", cid))[0]


def create(image, label, mode, config):
    if not IMAGE.fullmatch(image) or not re.fullmatch(r"[a-f0-9]{32}", label):
        raise RuntimeError("Unexpected image or lab identity")
    if mode != "none" and not re.fullmatch(r"container:[a-f0-9]{64}", mode):
        raise RuntimeError("Unexpected network mode")
    path = Path(config).resolve(strict=True)
    if not path.is_file() or path.suffix != ".json":
        raise RuntimeError("Unexpected fixture config")
    cid = docker("create", "--label", LABEL + "=" + label,
                 "--network", mode, "--read-only", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges", "--user", USER,
                 "--pids-limit", "64", "--memory", "256m",
                 "--log-driver", "none", "--restart", "no",
                 "--mount", f"type=bind,src={path},dst=/config.json,readonly",
                 image)
    info = inspect(cid)
    host = info["HostConfig"]
    mounts = info["Mounts"]
    if (info["Image"] != image or info["Config"]["Labels"].get(LABEL) != label
            or info["Config"]["User"] != USER or host["NetworkMode"] != mode
            or host["Privileged"] or not host["ReadonlyRootfs"]
            or host["PortBindings"] or host["CapAdd"] or host["CapDrop"] != ["ALL"]
            or not set(host["SecurityOpt"] or []).intersection(
                {"no-new-privileges", "no-new-privileges:true"})
            or host["PidsLimit"] != 64 or host["Memory"] != 256 * 1024 * 1024
            or host["LogConfig"]["Type"] != "none"
            or len(mounts) != 1 or mounts[0]["Type"] != "bind"
            or mounts[0]["RW"] or mounts[0]["Destination"] != "/config.json"
            or mounts[0]["Source"] != str(path)):
        raise RuntimeError("Unexpected traffic container isolation")
    return cid


def remove(cid, label, image):
    info = inspect(cid)
    if info["Config"]["Labels"].get(LABEL) != label or info["Image"] != image:
        raise RuntimeError("Refusing to remove unrelated container")
    docker("rm", "-f", cid)


class ContainerProcess:
    def __init__(self, cid):
        self.cid = cid

    def poll(self):
        state = inspect(self.cid)["State"]
        return None if state["Running"] else state["ExitCode"]


def inner(core, image, anchor, label):
    require_isolated()
    info = inspect(anchor)
    if (info["Image"] != image or info["HostConfig"]["NetworkMode"] != "none"
            or info["Config"]["Labels"].get(LABEL) != label
            or not info["State"]["Running"]):
        raise RuntimeError("Unexpected isolated namespace anchor")

    @contextmanager
    def factory(args):
        # Only the existing fixed laboratory Xray invocation is translated.
        if len(args) != 4 or args[:3] != [core, "run", "-config"]:
            raise RuntimeError("Unexpected laboratory process invocation")
        path = Path(args[3])
        if (path.is_symlink() or not path.is_absolute()
                or not path.parent.name.startswith("wnt-xray-traffic-")
                or path.parent.parent != Path(tempfile.gettempdir())
                or path.parent.stat().st_uid != os.getuid()
                or stat.S_IMODE(path.parent.stat().st_mode) != 0o700
                or path.name not in {"server.json", "valid.json", "wrong-user.json",
                                     "wrong-peer.json", "valid-after-negative.json", "p2p-blocked.json"}):
            raise RuntimeError("Refusing unexpected configuration mount")
        # A non-root container can read the single ephemeral file, but the
        # parent remains private on the host. Never copy secrets to an image.
        path.chmod(0o444)
        cid = create(image, label, "container:" + anchor, path)
        try:
            docker("start", cid)
            yield ContainerProcess(cid)
        finally:
            remove(cid, label, image)

    run_traffic(core, process_factory=factory)
    print("Actual container REALITY Vision traffic and invalid identities verified.", flush=True)


def outer(archive):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_XRAY_CONTAINER_LAB") != "1"
            or os.geteuid() == 0):
        raise RuntimeError("Explicit disposable Linux CI laboratory required")
    label = uuid4().hex
    tag = "wnt-xray-traffic:" + label
    image = None
    anchor = None
    with tempfile.TemporaryDirectory(prefix="wnt-xray-container-traffic-") as directory:
        folder = Path(directory)
        context = folder / "context"
        context.mkdir(mode=0o700)
        core = context / "xray"
        extract(Path(archive).resolve(strict=True), core)
        shutil.copyfile(Path(__file__).with_name("Dockerfile"), context / "Dockerfile")
        try:
            docker("build", "--network", "none", "--pull=false", "--tag", tag,
                   str(context), timeout=120)
            image = docker("image", "inspect", "--format", "{{.Id}}", tag)
            if not IMAGE.fullmatch(image):
                raise RuntimeError("Unexpected image identity")
            # Anchor owns the isolated loopback namespace; its unused SOCKS
            # listener is default deny and not involved in the traffic test.
            config = folder / "anchor.json"
            config.write_text(json.dumps({"log": {"loglevel": "none"},
                "inbounds": [{"listen": HOST, "port": 18444, "protocol": "socks",
                              "settings": {"auth": "noauth", "udp": False}}],
                "outbounds": [{"protocol": "blackhole"}]}), encoding="utf-8")
            config.chmod(0o444)
            anchor = create(image, label, "none", config)
            docker("start", anchor)
            state = inspect(anchor)["State"]
            pid = state["Pid"]
            if not state["Running"] or type(pid) is not int or pid <= 1:
                raise RuntimeError("Namespace anchor did not start")
            host_ns = os.stat("/proc/self/ns/net").st_ino
            target_ns = subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/stat",
                "-Lc", "%i", f"/proc/{pid}/ns/net"], capture_output=True, text=True,
                timeout=5, check=True).stdout.strip()
            if not target_ns.isdecimal() or int(target_ns) == host_ns:
                raise RuntimeError("Refusing host namespace")
            # This host-side harness retains the runner's existing Docker
            # group to manage lab containers via the local Unix socket.
            # It is not executed in any container's mount/PID namespace.
            subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/nsenter", "-t",
                str(pid), "-n", "--", "/usr/bin/setpriv", "--reuid", str(os.getuid()),
                "--regid", str(os.getgid()), "--init-groups", "--no-new-privs",
                "--", "/usr/bin/env", "GITHUB_ACTIONS=true",
                "WNT_XRAY_CONFIG_LAB=1", f"WNT_HOST_NETNS={host_ns}",
                sys.executable, str(Path(__file__).resolve()), "--inner",
                str(core), image, anchor, label], timeout=300, check=True)
        finally:
            if image is not None and IMAGE.fullmatch(image):
                failures = []
                # Recover only objects bearing this run's random label and
                # exact image identity, even after an interrupted inner run.
                ids = docker("ps", "-aq", "--no-trunc", "--filter",
                             "label=" + LABEL + "=" + label).splitlines()
                for cid in sorted(ids, key=lambda x: x == anchor):
                    try:
                        remove(cid, label, image)
                    except Exception:
                        failures.append("container")
                try:
                    docker("image", "rm", tag)
                except Exception:
                    failures.append("image")
                if failures:
                    raise RuntimeError("Container traffic laboratory cleanup failed")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--inner":
        inner(*sys.argv[2:])
    elif len(sys.argv) == 2:
        outer(sys.argv[1])
    else:
        raise SystemExit("Expected verified release archive")
