"""Disposable guest only; sources and digest manifest embedded by reviewed CI client."""
import hashlib
import hmac
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

SOURCES = None
MANIFEST = None
NAMES = ("amneziawg-go", "awg", "xray")
LIMITS = (32 * 1024 * 1024, 32 * 1024 * 1024, 100 * 1024 * 1024)


def stage(name):
    with open("/dev/ttyS1", "w") as stream:
        stream.write("WNT_MULTI_DEPLOY_STAGE:" + name + "\n")


def receive(folder, stream, manifest):
    if type(manifest) is not dict or set(manifest) != set(NAMES):
        raise ValueError("Invalid joint manifest")
    for name, limit in zip(NAMES, LIMITS):
        entry = manifest[name]
        if type(entry) is not tuple or len(entry) != 2:
            raise ValueError("Invalid binary entry")
        size, digest = entry
        if (type(size) is not int or not 64 <= size <= limit
                or type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            raise ValueError("Invalid joint binary metadata")
        data = stream.read(size)
        if (len(data) != size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest)
                or data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00"):
            raise ValueError("Invalid joint binary")
        path = folder / name
        with path.open("xb") as target:
            target.write(data)
        path.chmod(0o500)
    if stream.read(1):
        raise ValueError("Trailing joint payload")


def load_modules(sources):
    if type(sources) is not dict or set(sources) != {"wg", "awg", "xray"}:
        raise ValueError("Unexpected reviewed modules")
    modules = {}
    for name in ("wg", "awg", "xray"):
        scope = {"__name__": "wnt_joint_" + name}
        # Only the administrative client's fixed local checkout modules
        # are embedded in the authenticated command, never uploaded input.
        exec(compile(sources[name], "<reviewed " + name + ">", "exec"), scope)
        modules[name] = scope
    return modules


def admission(modules):
    wg, awg, xray = (modules[name] for name in ("wg", "awg", "xray"))
    import ipaddress
    networks = [ipaddress.ip_network(value) for value in
                (wg["BRIDGE"], wg["TUNNEL"], awg["BRIDGE"], awg["TUNNEL"], xray["BRIDGE"])]
    if any(a.overlaps(b) for i, a in enumerate(networks) for b in networks[i+1:]):
        raise RuntimeError("Joint profile subnet conflict")
    if len({("udp", wg["PORT"]), ("udp", awg["PORT"]), ("tcp", xray["PUBLISH_PORT"])}) != 3:
        raise RuntimeError("Joint profile port conflict")
    for module in (wg, awg, xray):
        if not module["subnet_clear"]() or not module["port_free"]():
            raise RuntimeError("Joint host inventory conflict")
    mem = [line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
           if line.startswith("MemAvailable:")]
    root = Path(wg["docker"]("info", "--format", "{{.DockerRootDir}}"))
    if (len(mem) != 1 or int(mem[0]) < 1280 * 1024 or len(os.sched_getaffinity(0)) < 2
            or not root.is_absolute() or not root.is_dir()
            or min(shutil.disk_usage("/").free, shutil.disk_usage(root).free) < 5120 * 1024**2):
        raise RuntimeError("Insufficient provisional joint resource budget")


def exercise(modules, folder):
    wg, awg, xray = (modules[name] for name in ("wg", "awg", "xray"))
    def with_wg(wg_health):
        def with_awg(awg_health):
            def with_xray(xray_health):
                stage("all-live")
                # All three callbacks run while all three actual server
                # containers and client paths are live. No fallback.
                for health in (wg_health, awg_health, xray_health):
                    health()
                stage("all-traffic")
            xray["deploy"](folder, folder / "xray", alongside=with_xray)
            wg_health()
            awg_health()
            stage("xray-cleaned")
        awg["deploy"](folder, alongside=with_awg)
        wg_health()
        stage("awg-cleaned")
    wg["deploy"](alongside=with_wg)
    stage("wg-cleaned")

def exercise_durable(modules, folder):
    """Keep all three restored server instances alive during traffic checks."""
    wg, awg, xray = (modules[name] for name in ("wg", "awg", "xray"))
    import json
    import stat
    states = {}

    def record(protocol, cid, config, server_pub, peer_pub):
        if protocol not in ("wg", "awg", "xray") or protocol in states:
            raise RuntimeError("Unexpected durable state identity")
        if not re.fullmatch(r"[a-f0-9]{64}", cid):
            raise RuntimeError("Invalid durable container ID")
        if (not config.is_absolute() or config.is_symlink()
                or not stat.S_ISREG(config.stat().st_mode)
                or config.stat().st_uid != 0
                or config.parent.stat().st_mode & 0o077):
            raise RuntimeError("Unprotected durable config")
        if protocol != "xray" and (config.stat().st_mode & 0o077
                or not all(isinstance(k, str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", k)
                           for k in (server_pub, peer_pub))):
            raise RuntimeError("Invalid durable peer metadata")
        row = modules[protocol]["inspect"]("container", cid)
        mounts = [m for m in row["Mounts"] if m["Type"] == "bind"]
        if (not row["State"]["Running"]
                or row["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
                or len(mounts) != 1 or mounts[0]["RW"]
                or mounts[0]["Source"] != str(config)):
            raise RuntimeError("Unexpected durable container state")
        states[protocol] = {
            "id": cid, "image": row["Image"], "config": str(config),
            "sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "server_public": server_pub, "peer_public": peer_pub,
        }

    def check_checkpoint():
        if set(states) != {"wg", "awg", "xray"} or len({v["id"] for v in states.values()}) != 3:
            raise RuntimeError("Incomplete joint checkpoint")
        # No private keys or configuration contents enter the checkpoint.
        # Keep even the public metadata private and out of CI logs.
        checkpoint = folder / "reboot-state.json"
        fd = os.open(checkpoint, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump(states, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        loaded = json.loads(checkpoint.read_text(encoding="ascii"))
        if loaded != states:
            raise RuntimeError("Checkpoint round trip failed")
        for protocol, state in loaded.items():
            row = modules[protocol]["inspect"]("container", state["id"])
            if (not row["State"]["Running"] or row["Image"] != state["image"]
                    or row["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped"
                    or hashlib.sha256(Path(state["config"]).read_bytes()).hexdigest() != state["sha256"]):
                raise RuntimeError("Checkpoint verification failed")
        stage("durable-checkpoint")
        # Save an independently verifiable handoff on the guest disk.
        # This first handoff gate preserves metadata only, not live resources.
        handoff = Path("/var/lib/wnt-vpn-reboot-lab")
        handoff.mkdir(mode=0o700)
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot_id):
            raise RuntimeError("Invalid checkpoint boot identity")
        document = {"version": 1, "boot_id": boot_id, "containers": loaded}
        fd = os.open(handoff / "checkpoint.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump(document, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        fd = os.open(handoff, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        stage("durable-handoff")
        checkpoint.unlink()
        # Deliberately transfer ownership to the post-boot verifier. This
        # process runs only in the disposable VM, whose disk is destroyed
        # by CI even on failure. Bypass context cleanup so the exact live
        # containers and bind-mounted files survive until the power cycle.
        # The transient systemd unit reaps its client and fixture processes.
        os.sync()
        print("WNT_MULTI_REBOOT_HANDOFF_OK", flush=True)
        os._exit(0)

    # Xray creates its own fixed fixture files; use a separate private
    # workspace for the second exercise, retaining the reviewed core.
    with tempfile.TemporaryDirectory(prefix="wnt-durable-xray-", dir=str(folder)) as directory:
        def with_wg(wg_health):
            def with_awg(awg_health):
                def with_xray(xray_health):
                    stage("durable-all-live")
                    for health in (wg_health, awg_health, xray_health):
                        health()
                    stage("durable-all-traffic")
                    check_checkpoint()
                xray["deploy"](Path(directory), folder / "xray", durable_alongside=with_xray, durable_state=record)
                wg_health()
                awg_health()
            awg["deploy"](folder, durable_alongside=with_awg, durable_state=record)
            wg_health()
        wg["deploy"](durable_alongside=with_wg, durable_state=record)
    stage("durable-cleaned")



def main():
    import fcntl
    import subprocess
    marker = Path("/etc/wnt-docker-bootstrap-lab")
    if (os.geteuid() != 0 or marker.is_symlink()
            or marker.read_text().strip() != "disposable-cloud-vm-v1"):
        raise RuntimeError("Disposable VM required")
    virt = subprocess.run(["/usr/bin/systemd-detect-virt"], capture_output=True,
                          timeout=5, check=False)
    if virt.returncode or virt.stdout.strip() not in (b"qemu", b"kvm"):
        raise RuntimeError("Disposable VM required")
    os.umask(0o077)
    with open("/run/lock/wnt-vpn-deployment-lab.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="wnt-multi-vm-", dir="/var/tmp") as directory:
            folder = Path(directory)
            stage("binary-verify")
            receive(folder, sys.stdin.buffer, MANIFEST)
            modules = load_modules(SOURCES)
            stage("admission")
            admission(modules)
            exercise(modules, folder)
            exercise_durable(modules, folder)
    print("WNT_MULTI_DEPLOYMENT_OK", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Joint disposable deployment failed") from None
