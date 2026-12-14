"""Disposable CI only. No public SSH destinations or general remote executor."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import sys
import threading
import time

import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wnt_master.api import ApiError
from wnt_master.ssh_preflight import SESSION_TIMEOUT, _fingerprint, probe

HOST = "127.0.0.1"
USER = "wntlab"
REMOTE = "/usr/local/lib/wnt-docker-lab/receive-bootstrap.py"
NAMES = ("install-docker.sh", "ssh-bootstrap.sh")
SOURCE = Path(__file__).resolve().parent
COMMAND = "sudo -n -- " + REMOTE
MAX_OUTPUT = 4096


def bundle(*, tampered=False):
    files = {name: (SOURCE / name).read_bytes() for name in NAMES}
    if tampered:
        files[NAMES[0]] += b"\n# altered test fixture\n"
    return json.dumps({name: base64.b64encode(data).decode("ascii")
                       for name, data in files.items()}, separators=(",", ":")).encode("ascii")


def command_for(mode):
    if mode == "seeded":
        return COMMAND
    if mode != "admin":
        raise ValueError("Unknown laboratory mode")
    # No user input, uploaded bytes or remote-provided text enters this
    # command. The source and expected digests are from the same reviewed
    # local checkout. Shell quoting preserves a single Python argument.
    receiver = (SOURCE / "receive-bootstrap.py").read_text("ascii")
    entry = "sys.exit(main())"
    if receiver.count(entry) != 1:
        raise ValueError("Unexpected receiver entry point")
    manifest = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest()
                for name in NAMES}
    receiver = receiver.replace(entry, "sys.exit(main(embedded_manifest=" + repr(manifest) + "))")
    return "sudo -n -- /usr/bin/python3 -I -c " + shlex.quote(receiver)


def awg_command():
    folder = Path(os.environ["RUNNER_TEMP"]) / "wnt-awg-bin"
    manifest, payload = {}, []
    for name in ("amneziawg-go", "awg"):
        path = folder / name
        if path.is_symlink() or not path.is_file() or not 1 <= path.stat().st_size <= 32 * 1024 * 1024:
            raise ValueError("Invalid reviewed AWG build output")
        data = path.read_bytes()
        if not 1 <= len(data) <= 32 * 1024 * 1024:
            raise ValueError("Invalid AWG binary size")
        manifest[name] = (len(data), hashlib.sha256(data).hexdigest())
        payload.append(data)
    source = (SOURCE / "amneziawg_deployment.py").read_text("ascii")
    anchor = "EXPECTED_BINARIES = None"
    if source.count(anchor) != 1:
        raise ValueError("Unexpected AWG receiver manifest anchor")
    source = source.replace(anchor, "EXPECTED_BINARIES = " + repr(manifest))
    return ("sudo -n -- /usr/bin/systemd-run --quiet --wait --pipe --collect "
            "--unit=wnt-amneziawg-deployment-lab --property=RuntimeMaxSec=1080 "
            "--property=TimeoutStopSec=15 /usr/bin/python3 -I -c " + shlex.quote(source),
            payload)


def xray_command():
    path = Path(os.environ["RUNNER_TEMP"]) / "wnt-xray-bin" / "xray"
    if path.is_symlink() or not path.is_file() or not 64 <= path.stat().st_size <= 100 * 1024 * 1024:
        raise ValueError("Invalid reviewed Xray executable")
    data = path.read_bytes()
    if not 64 <= len(data) <= 100 * 1024 * 1024:
        raise ValueError("Invalid Xray executable size")
    # Concatenate two reviewed local modules, not caller-provided source.
    profile_source = SOURCE.parents[1] / "server-agent" / "xray-lab" / "vps_profile.py"
    source = profile_source.read_text("ascii") + "\n" + (SOURCE / "xray_deployment.py").read_text("ascii")
    anchor = "EXPECTED_CORE = None"
    if source.count(anchor) != 1:
        raise ValueError("Unexpected Xray receiver manifest anchor")
    source = source.replace(anchor, "EXPECTED_CORE = " + repr((len(data), hashlib.sha256(data).hexdigest())))
    return ("sudo -n -- /usr/bin/systemd-run --quiet --wait --pipe --collect "
            "--unit=wnt-xray-deployment-lab --property=RuntimeMaxSec=1080 "
            "--property=TimeoutStopSec=15 /usr/bin/python3 -I -c " + shlex.quote(source),
            data)


def multi_command():
    sources = {
        "wg": (SOURCE / "wireguard_deployment.py").read_text("ascii"),
        "awg": (SOURCE / "amneziawg_deployment.py").read_text("ascii"),
        "xray": (SOURCE.parents[1] / "server-agent" / "xray-lab" / "vps_profile.py").read_text("ascii")
                + "\n" + (SOURCE / "xray_deployment.py").read_text("ascii"),
    }
    folder = Path(os.environ["RUNNER_TEMP"])
    manifest, payload = {}, []
    for name, directory, limit in (
            ("amneziawg-go", "wnt-awg-bin", 32 * 1024 * 1024),
            ("awg", "wnt-awg-bin", 32 * 1024 * 1024),
            ("xray", "wnt-xray-bin", 100 * 1024 * 1024)):
        path = folder / directory / name
        if path.is_symlink() or not path.is_file() or not 64 <= path.stat().st_size <= limit:
            raise ValueError("Invalid reviewed joint binary")
        data = path.read_bytes()
        if not 64 <= len(data) <= limit:
            raise ValueError("Invalid joint binary size")
        manifest[name] = (len(data), hashlib.sha256(data).hexdigest())
        payload.append(data)
    source = (SOURCE / "multi_deployment.py").read_text("ascii")
    for marker, value in (("SOURCES = None", sources), ("MANIFEST = None", manifest)):
        if source.count(marker) != 1:
            raise ValueError("Unexpected joint receiver anchor")
        source = source.replace(marker, marker.split(" = ")[0] + " = " + repr(value), 1)
    if len(source.encode("ascii")) > 100 * 1024:
        raise ValueError("Joint command exceeds bounded source size")
    return ("sudo -n -- /usr/bin/systemd-run --quiet --wait --pipe --collect "
            "--unit=wnt-multi-deployment-lab --property=RuntimeMaxSec=3000 "
            "--property=TimeoutStopSec=15 /usr/bin/python3 -I -c " + shlex.quote(source),
            payload)


def execute(port, password, fingerprint, *, confirmed=False, tampered=False, mode="seeded", operation="bootstrap"):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_SSH_BOOTSTRAP_LAB") != "1"
            or confirmed is not True or mode not in ("seeded", "admin")
            or operation not in ("bootstrap", "wireguard", "amneziawg", "xray", "multi")
            or (operation != "bootstrap" and (mode != "admin" or tampered))
            or type(tampered) is not bool or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(password, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", password)
            or not isinstance(fingerprint, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint)):
        raise ApiError("Explicit disposable SSH laboratory approval required")
    sock = transport = channel = watchdog = None
    try:
        sock = socket.create_connection((HOST, port), timeout=8)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = 8
        transport.auth_timeout = 8
        watchdog = threading.Timer(3120 if operation == "multi" else 1200, transport.close)
        watchdog.daemon = True
        watchdog.start()
        transport.start_client(timeout=8)
        if not hmac.compare_digest(_fingerprint(transport.get_remote_server_key()), fingerprint):
            raise ApiError("SSH host key mismatch; no password was sent")
        transport.auth_password(USER, password, fallback=False)
        if not transport.is_authenticated():
            raise ApiError("SSH authentication rejected")
        transport.set_keepalive(15)
        channel = transport.open_session(timeout=SESSION_TIMEOUT)
        channel.settimeout(SESSION_TIMEOUT)
        if operation == "multi":
            command, payload = multi_command()
            channel.exec_command(command)
            for data in payload:
                channel.sendall(data)
        elif operation == "xray":
            command, payload = xray_command()
            channel.exec_command(command)
            channel.sendall(payload)
        elif operation == "amneziawg":
            command, payload = awg_command()
            channel.exec_command(command)
            for data in payload:
                channel.sendall(data)
        elif operation == "wireguard":
            source = (SOURCE / "wireguard_deployment.py").read_text("ascii")
            channel.exec_command("sudo -n -- /usr/bin/systemd-run --quiet --wait --pipe --collect "
                                 "--unit=wnt-wireguard-deployment-lab --property=RuntimeMaxSec=1080 "
                                 "--property=TimeoutStopSec=15 /usr/bin/python3 -I -c " + shlex.quote(source))
        else:
            channel.exec_command(command_for(mode))
            channel.sendall(bundle(tampered=tampered))
        channel.shutdown_write()
        output = bytearray()
        discarded = 0
        deadline = time.monotonic() + (3080 if operation == "multi" else 1160)
        while True:
            if channel.recv_ready():
                output.extend(channel.recv(1024))
            if channel.recv_stderr_ready():
                discarded += len(channel.recv_stderr(1024))
            if len(output) + discarded > MAX_OUTPUT:
                raise ApiError("SSH bootstrap response exceeded limit")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                status = channel.recv_exit_status()
                if tampered:
                    if status == 2 and bytes(output) == b"WNT_DELIVERY_REJECTED\n":
                        return None
                    raise ApiError("Altered installer was not explicitly rejected")
                if status != 0:
                    raise ApiError("SSH bootstrap command failed")
                if operation == "multi":
                    if bytes(output) != (b"WNT_XRAY_DEPLOYMENT_OK\nWNT_AWG_DEPLOYMENT_OK\n"
                                         b"WNT_WG_DEPLOYMENT_OK\nWNT_MULTI_REBOOT_HANDOFF_OK\n"):
                        raise ApiError("Invalid joint deployment receipt")
                    return True
                if operation == "xray":
                    if bytes(output) != b"WNT_XRAY_DEPLOYMENT_OK\n":
                        raise ApiError("Invalid Xray deployment receipt")
                    return True
                if operation == "amneziawg":
                    if bytes(output) != b"WNT_AWG_DEPLOYMENT_OK\n":
                        raise ApiError("Invalid AmneziaWG deployment receipt")
                    return True
                if operation == "wireguard":
                    if bytes(output) != b"WNT_WG_DEPLOYMENT_OK\n":
                        raise ApiError("Invalid WireGuard deployment receipt")
                    return True
                match = re.fullmatch(
                    rb"WNT_DELIVERY_VERIFIED\nWNT_SSH_BOOTSTRAP=1\nversion=([a-zA-Z0-9.+:~_-]{1,128})\npid=([0-9]{1,10})\ncontainer=ok\n",
                    bytes(output))
                if not match or int(match[2]) <= 1:
                    raise ApiError("Invalid SSH bootstrap receipt")
                return match[1].decode("ascii"), int(match[2])
            if time.monotonic() >= deadline:
                raise ApiError("SSH bootstrap timed out; state is unknown")
            time.sleep(0.05)
    except ApiError:
        raise
    except (OSError, EOFError, ValueError, paramiko.SSHException):
        raise ApiError("SSH bootstrap failed; remote state is unknown") from None
    finally:
        if watchdog is not None:
            watchdog.cancel()
        for resource in (channel, transport, sock):
            if resource is not None:
                try:
                    resource.close()
                except (OSError, EOFError, paramiko.SSHException):
                    pass


def seed(folder, nonce, password, mode):
    source = Path(__file__).resolve().parent
    key = folder / "host-ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, timeout=15, stdout=subprocess.DEVNULL)
    public = key.with_suffix(".pub").read_text().strip()
    parts = public.split()
    if parts[0] != "ssh-ed25519":
        raise RuntimeError("Unexpected generated host key")
    trusted = _fingerprint(paramiko.Ed25519Key(data=base64.b64decode(parts[1], validate=True)))
    password_hash = subprocess.run(["openssl", "passwd", "-6", "-stdin"],
        input=password+"\n", text=True, capture_output=True, check=True, timeout=10).stdout.strip()
    if not password_hash.startswith("$6$"):
        raise RuntimeError("Unexpected password hash")
    config = {
        "disable_root": True,
        "ssh_pwauth": True,
        "ssh_quiet_keygen": True,
        "ssh_deletekeys": True,
        "ssh_genkeytypes": ["ed25519"],
        "ssh_keys": {"ed25519_private": key.read_text(), "ed25519_public": public},
        "ssh_publish_hostkeys": {"enabled": False},
        "users": [{"name": USER, "lock_passwd": False, "hashed_passwd": password_hash,
                   "shell": "/bin/sh",
                   "sudo": ['ALL=(root) NOPASSWD: /usr/bin/true "", ' + REMOTE + ' ""']}],
        "package_update": False, "package_upgrade": False,
        "write_files": [
            {"path": "/etc/wnt-docker-bootstrap-lab", "permissions": "0600",
             "content": "disposable-cloud-vm-v1\n"},
            {"path": "/run/wnt-lab-password.hash", "permissions": "0600",
             "content": USER + ":" + password_hash + "\n"},
            {"path": "/etc/ssh/sshd_config.d/00-wnt-lab.conf", "permissions": "0600",
             "content": "PasswordAuthentication yes\nAuthenticationMethods password\n"
                        "PermitRootLogin no\nPermitEmptyPasswords no\n"
                        "AllowUsers wntlab\nAllowTcpForwarding no\n"
                        "AllowAgentForwarding no\nX11Forwarding no\n"
                        "KbdInteractiveAuthentication no\nMaxSessions 2\n"
                        "LogLevel VERBOSE\n"},
            {"path": "/usr/local/lib/wnt-docker-lab/delivery-manifest.json",
             "permissions": "0600", "content": json.dumps({name: hashlib.sha256(
                 (source / name).read_bytes()).hexdigest() for name in NAMES})},
            *[{"path": "/usr/local/lib/wnt-docker-lab/" + name, "permissions": "0700",
               "content": (source / name).read_text()}
              for name in ("receive-bootstrap.py", "verify-ssh-ready.sh",
                            "ssh-journal-categories.sh")],
        ],
        "runcmd": [["/bin/sh", "/usr/local/lib/wnt-docker-lab/verify-ssh-ready.sh", nonce]],
    }
    if mode == "admin":
        # Ordinary administrative sudo, exclusively in this disposable VM.
        # No WNT receiver, manifest or installer is installed by cloud-init.
        config["users"][0]["sudo"] = ["ALL=(ALL) NOPASSWD: ALL"]
        config["write_files"] = [row for row in config["write_files"] if
            row["path"] not in (REMOTE, "/usr/local/lib/wnt-docker-lab/delivery-manifest.json")]
        config["runcmd"][0].append("admin")
    (folder / "user-data").write_text("#cloud-config\n" + json.dumps(config) + "\n")
    (folder / "meta-data").write_text("instance-id: wnt-ssh-" + nonce + "\nlocal-hostname: wnt-ssh-lab\n")
    subprocess.run(["cloud-localds", str(folder/"seed.img"), str(folder/"user-data"),
                    str(folder/"meta-data")], check=True, timeout=30)
    return trusted


def main():
    if (len(sys.argv) != 4 or sys.argv[3] not in ("seeded", "admin") or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("WNT_SSH_BOOTSTRAP_LAB") != "1" or os.geteuid() == 0):
        raise RuntimeError("Disposable hosted SSH laboratory required")
    os.umask(0o077)
    base = Path(sys.argv[1]).resolve(strict=True)
    folder = Path(sys.argv[2]).resolve(strict=True)
    if base.name != "noble-server-cloudimg-amd64.img" or not folder.is_dir() or any(folder.iterdir()):
        raise RuntimeError("Expected verified Ubuntu image and empty private directory")
    if folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
        raise RuntimeError("Private laboratory directory required")
    nonce, password = secrets.token_hex(16), secrets.token_urlsafe(32)
    mode = sys.argv[3]
    fingerprint = seed(folder, nonce, password, mode)
    disk = folder / "guest.qcow2"
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(base), str(disk), "16G"], check=True, timeout=30)
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    acceleration = ["-accel", "tcg,thread=multi", "-cpu", "max"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        acceleration = ["-accel", "kvm", "-cpu", "host"]
    vm_args = ["qemu-system-x86_64", *acceleration, "-m", "4096", "-smp", "2",
        "-display", "none", "-monitor", "none", "-serial", "file:"+str(folder/"serial.log"),
        "-serial", "file:"+str(folder/"bootstrap.log"), "-no-reboot",
        "-drive", f"file={disk},if=virtio,format=qcow2",
        "-drive", f"file={folder/'seed.img'},if=virtio,format=raw,readonly=on",
        "-netdev", f"user,id=guestnet,hostfwd=tcp:{HOST}:{port}-:22",
        "-device", "virtio-net-pci,netdev=guestnet"]
    vm = subprocess.Popen(vm_args, stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 900
        ready = ("WNT_SSH_READY:" + nonce).encode("ascii")
        log = folder / "bootstrap.log"
        while time.monotonic() < deadline:
            if vm.poll() is not None:
                raise RuntimeError("Guest stopped before SSH readiness")
            if log.exists() and ready in log.read_bytes().splitlines():
                break
            time.sleep(1)
        else:
            raise RuntimeError("Guest SSH readiness timeout")
        # No trust-on-first-use: reject a deliberately wrong pin before
        # performing the actual read-only Master preflight.
        wrong = "SHA256:" + ("A" if fingerprint[7] != "A" else "B") + fingerprint[8:]
        try:
            execute(port, password, wrong, confirmed=True, mode=mode)
        except ApiError as error:
            if "host key mismatch" not in str(error):
                raise
        else:
            raise RuntimeError("Wrong SSH fingerprint was accepted")
        # Read-only diagnostics use a separate authenticated connection.
        # Allow the guest journal follower to capture the prior handshake.
        print("Wrong host fingerprint rejected before authentication.", flush=True)
        before = probe(HOST, port, USER, password, fingerprint, confirmed=True)
        if not before.ready_for_review or before.docker_present:
            raise RuntimeError("Guest is not a clean supported VPS")
        execute(port, password, fingerprint, confirmed=True, tampered=True, mode=mode)
        rejected = probe(HOST, port, USER, password, fingerprint, confirmed=True)
        if rejected != before:
            raise RuntimeError("Rejected bundle changed preflight state")
        print("Altered installer rejected; Docker still absent.", flush=True)
        first = execute(port, password, fingerprint, confirmed=True, mode=mode)
        after = probe(HOST, port, USER, password, fingerprint, confirmed=True)
        if not after.ready_for_review or not after.docker_present:
            raise RuntimeError("Docker missing after remote bootstrap")
        second = execute(port, password, fingerprint, confirmed=True, mode=mode)
        if first != second:
            raise RuntimeError("SSH rerun changed package version or daemon PID")
        print("Verified actual Master preflight, digest-checked SSH installer delivery, container execution and idempotent rerun in " + mode + " mode.", flush=True)
        if mode == "admin":
            execute(port, password, fingerprint, confirmed=True, mode=mode, operation="multi")
            print("Verified simultaneous WireGuard, AmneziaWG and Xray traffic, individual negative checks and reverse cleanup on newly provisioned VM.", flush=True)
            # Fixed command against the disposable loopback VM only. The
            # original host pin remains mandatory before sending a password.
            def guest_boot_command(command, *, expected=(0,)):
                with socket.create_connection((HOST, port), timeout=8) as sock:
                    with paramiko.Transport(sock) as transport:
                        transport.banner_timeout = 8
                        transport.auth_timeout = 8
                        transport.start_client(timeout=8)
                        if not hmac.compare_digest(_fingerprint(transport.get_remote_server_key()), fingerprint):
                            raise RuntimeError("Reboot guest host pin mismatch")
                        transport.auth_password(USER, password, fallback=False)
                        with transport.open_session(timeout=SESSION_TIMEOUT) as channel:
                            channel.settimeout(180)
                            channel.exec_command(command)
                            channel.shutdown_write()
                            output = channel.makefile("rb").read(129)
                            status = channel.recv_exit_status()
                            if status not in expected or len(output) > 128:
                                raise RuntimeError("Fixed guest reboot command failed")
                            return output.strip()
            boot_before = guest_boot_command("/usr/bin/cat /proc/sys/kernel/random/boot_id")
            if not re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_before):
                raise RuntimeError("Invalid initial boot identity")
            checkpoint_digest = guest_boot_command(
                "sudo -n -- /usr/bin/sha256sum /var/lib/wnt-vpn-reboot-lab/checkpoint.json")
            if not re.fullmatch(rb"[0-9a-f]{64}  /var/lib/wnt-vpn-reboot-lab/checkpoint.json", checkpoint_digest):
                raise RuntimeError("Invalid VPN checkpoint digest")
            # Verify metadata schema and original boot identity without
            # returning any of the checkpoint contents over SSH.
            verify_checkpoint = (
                "import json,os,stat; from pathlib import Path; "
                "p=Path('/var/lib/wnt-vpn-reboot-lab/checkpoint.json'); "
                "assert not p.is_symlink() and p.stat().st_uid==0 "
                "and stat.S_IMODE(p.stat().st_mode)==0o600; "
                "d=json.loads(p.read_text()); "
                "assert d['version']==1 and set(d['containers'])=={'wg','awg','xray'}; "
                "print(d['boot_id'])")
            checkpoint_command = "sudo -n -- /usr/bin/python3 -I -c " + shlex.quote(verify_checkpoint)
            if guest_boot_command(checkpoint_command) != boot_before:
                raise RuntimeError("VPN checkpoint boot identity mismatch")
            # A bounded, isolated persistence canary. No published ports,
            # no VPN keys, no host mounts, no capabilities, no public network.
            # The fixed image was already used by the bootstrap smoke test,
            # but explicitly pull it before creating the durable container.
            guest_boot_command("sudo -n -- /usr/bin/docker pull -q docker.io/library/alpine:3.22 >/dev/null")
            canary = guest_boot_command(
                "sudo -n -- /usr/bin/docker create --name wnt-reboot-canary "
                "--label wnt.vm.reboot=canary --restart unless-stopped --network none "
                "--cap-drop ALL --security-opt no-new-privileges --read-only "
                "--memory 32m --pids-limit 16 --log-driver none "
                "docker.io/library/alpine:3.22 /bin/sleep infinity")
            if not re.fullmatch(rb"[0-9a-f]{64}", canary):
                raise RuntimeError("Invalid reboot canary identity")
            guest_boot_command("sudo -n -- /usr/bin/docker start wnt-reboot-canary")
            def canary_state():
                return guest_boot_command(
                    "sudo -n -- /usr/bin/docker inspect --type container "
                    "--format '{{.Id}} {{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' "
                    "wnt-reboot-canary")
            if canary_state() != canary + b" true unless-stopped":
                raise RuntimeError("Unexpected initial reboot canary state")
            # Store a non-secret fixture in the VM filesystem and verify its
            # digest after boot. This is not yet a VPN configuration store.
            fixture = guest_boot_command(
                "sudo -n -- /bin/sh -c 'umask 077; mkdir /var/lib/wnt-reboot-canary "
                "&& printf wnt-reboot-fixture-v1 > /var/lib/wnt-reboot-canary/config "
                "&& sha256sum /var/lib/wnt-reboot-canary/config'")
            if not re.fullmatch(rb"[0-9a-f]{64}  /var/lib/wnt-reboot-canary/config", fixture):
                raise RuntimeError("Invalid persistence fixture digest")
            # Schedule a clean poweroff. QEMU exits, then we boot the exact
            # same writable disk again; never rebuild or reseed the guest.
            guest_boot_command("sudo -n -- /usr/bin/systemd-run --quiet --on-active=3s /usr/bin/systemctl poweroff")
            vm.wait(timeout=180)
            if vm.returncode != 0:
                raise RuntimeError("Guest did not power off cleanly")
            vm = subprocess.Popen(vm_args, stdin=subprocess.DEVNULL)
            deadline = time.monotonic() + 900
            while time.monotonic() < deadline:
                if vm.poll() is not None:
                    raise RuntimeError("Guest stopped during second boot")
                try:
                    # Only test TCP readiness here; no credential retry.
                    with socket.create_connection((HOST, port), timeout=2) as sock:
                        sock.settimeout(2)
                        if sock.recv(256).startswith(b"SSH-"):
                            break
                except OSError:
                    pass
                time.sleep(2)
            else:
                raise RuntimeError("Second boot SSH readiness timeout")
            boot_after = guest_boot_command("/usr/bin/cat /proc/sys/kernel/random/boot_id")
            if (not re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_after)
                    or boot_after == boot_before):
                raise RuntimeError("New kernel boot identity not verified")
            print("Verified new kernel boot identity and unchanged SSH host pin.", flush=True)
            if guest_boot_command(
                    "sudo -n -- /usr/bin/sha256sum /var/lib/wnt-vpn-reboot-lab/checkpoint.json") != checkpoint_digest:
                raise RuntimeError("VPN checkpoint changed across reboot")
            if guest_boot_command(checkpoint_command) != boot_before:
                raise RuntimeError("Original VPN checkpoint identity lost")
            print("Verified VPN checkpoint metadata across actual VPS power cycle.", flush=True)

            # SSH can become ready before Docker completes its boot job.
            # Poll read-only systemd state with a bounded deadline. Do not
            # start the service or run the installer to make this test pass.
            if guest_boot_command("sudo -n -- /usr/bin/systemctl is-enabled docker.service") != b"enabled":
                raise RuntimeError("Docker not enabled after reboot")
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                state = guest_boot_command(
                    "sudo -n -- /usr/bin/systemctl is-active docker.service",
                    expected=(0, 3))
                if state == b"active":
                    break
                if state not in (b"activating", b"inactive", b"reloading"):
                    raise RuntimeError("Docker entered unexpected boot state")
                time.sleep(5)
            else:
                raise RuntimeError("Docker automatic startup readiness timeout")
            print("Verified Docker automatic startup after power cycle.", flush=True)
            # Inspect only; do not start, recreate or reconfigure a VPN.
            # The root-only checkpoint was generated by the guarded lab.
            verify_live = """
import hashlib, json, os, re, subprocess, time
from pathlib import Path
assert os.geteuid() == 0
assert Path('/etc/wnt-docker-bootstrap-lab').read_text().strip() == 'disposable-cloud-vm-v1'
states = json.loads(Path('/var/lib/wnt-vpn-reboot-lab/checkpoint.json').read_text())['containers']
assert set(states) == {'wg','awg','xray'}
def docker(*args):
    return subprocess.check_output(['/usr/bin/docker', *args], stderr=subprocess.DEVNULL, timeout=15).decode().strip()
deadline = time.monotonic() + 120
while True:
    ready = True
    for name, state in states.items():
        cid = state['id']
        assert re.fullmatch('[a-f0-9]{64}', cid)
        path = Path(state['config'])
        assert path.is_absolute() and not path.is_symlink()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == state['sha256']
        row = json.loads(docker('inspect','--type','container',cid))[0]
        assert row['Id'] == cid and row['Image'] == state['image']
        assert row['HostConfig']['RestartPolicy']['Name'] == 'unless-stopped'
        mounts = [m for m in row['Mounts'] if m['Type'] == 'bind']
        assert len(mounts) == 1 and not mounts[0]['RW'] and mounts[0]['Source'] == str(path)
        if not row['State']['Running']:
            ready = False
            continue
        if name != 'xray':
            tool, iface = ('wg','labwg0') if name == 'wg' else ('awg','labawg0')
            try:
                public = docker('exec',cid,tool,'show',iface,'public-key')
                peers = docker('exec',cid,tool,'show',iface,'peers')
            except subprocess.CalledProcessError:
                ready = False
                continue
            assert public == state['server_public'] and peers == state['peer_public']
        pid = row['State']['Pid']
        assert type(pid) is int and pid > 1
        for family in ('-4','-6'):
            routes = subprocess.check_output(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/sbin/ip',family,'route','show','default'],timeout=10)
            assert not routes.strip()
    if ready:
        break
    if time.monotonic() >= deadline:
        raise RuntimeError('VPN startup timeout')
    time.sleep(2)
print('WNT_VPN_POSTBOOT_OK')
"""
            if guest_boot_command("sudo -n -- /usr/bin/python3 -I -c " + shlex.quote(verify_live)) != b"WNT_VPN_POSTBOOT_OK":
                raise RuntimeError("VPN post-boot verification failed")
            print("Verified same three VPN containers and restored peer identities after VPS power cycle.", flush=True)
            guest_boot_command("sudo -n -- /bin/rm /var/lib/wnt-vpn-reboot-lab/checkpoint.json")
            guest_boot_command("sudo -n -- /bin/rmdir /var/lib/wnt-vpn-reboot-lab")

            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                state = canary_state()
                if state == canary + b" true unless-stopped":
                    break
                if state != canary + b" false unless-stopped":
                    raise RuntimeError("Reboot canary identity or policy changed")
                time.sleep(3)
            else:
                raise RuntimeError("Container automatic restart timeout")
            if guest_boot_command(
                    "sudo -n -- /usr/bin/sha256sum /var/lib/wnt-reboot-canary/config") != fixture:
                raise RuntimeError("Persistence fixture changed across reboot")
            guest_boot_command("sudo -n -- /usr/bin/docker rm -f wnt-reboot-canary")
            guest_boot_command("sudo -n -- /bin/rm /var/lib/wnt-reboot-canary/config")
            guest_boot_command("sudo -n -- /bin/rmdir /var/lib/wnt-reboot-canary")
            print("Verified same isolated container autostart and unchanged disk fixture.", flush=True)
            after_reboot = probe(HOST, port, USER, password, fingerprint, confirmed=True)
            if not after_reboot.ready_for_review or not after_reboot.docker_present:
                raise RuntimeError("Post-reboot Master preflight failed")
            print("Verified new kernel boot, unchanged SSH host pin and Docker service without reinstall.", flush=True)

    finally:
        if vm.poll() is None:
            time.sleep(2)  # flush allowlisted guest journal categories
            vm.terminate()
            try:
                vm.wait(timeout=15)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait(timeout=15)
        # Only known stage labels may be printed. Never dump raw serial or
        # cloud-init logs: seed contains a disposable password hash and host
        # private key. The parent CI deletes the whole folder.
        log = folder / "bootstrap.log"
        allowed = {b"WNT_SSH_STAGE:" + x for x in
                   (b"entry", b"account", b"sudo", b"sshd", b"restart", b"package-idle", b"ready",
                    b"bootstrap", b"container-test")}
        if log.is_file():
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 1048576))
                lines = stream.read(1048576).splitlines()
            stages = [line.decode("ascii") for line in lines if line in allowed]
            failures = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_SSH_FAIL:(entry|account|sudo|sshd|restart|package-idle|ready|bootstrap-lock|bootstrap|verify-daemon|container-test|receipt):[0-9]{1,3}", line)]
            docker_stages = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_DOCKER_STAGE:(bootstrap-guard-passed|apt-update|apt-install|service-start|daemon-verify)", line)]
            wg_stages = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_WG_DEPLOY_STAGE:(inventory|prerequisites|image|conflict|deploy|tunnel|revoke|restart-export|restart-stop|restart-restore|restart-revoked|restart-survivor|cleanup)", line)]
            awg_stages = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_AWG_DEPLOY_STAGE:(binary-verify|inventory|prerequisites|image|image-pull|image-digest|image-build|image-identity|image-error-(?:builder-feature|package|storage|network|permission|other)|binary-runtime|conflict|deploy|tunnel|uapi-admission|uapi-start|uapi-cleaned|revoke|restart-export|restart-stop|restart-restore|restart-revoked|restart-survivor|cleanup)", line)]
            xray_stages = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_XRAY_DEPLOY_STAGE:(binary-verify|inventory|image|conflict|network|container|valid|wrong-user|wrong-peer|valid-after-negative|cleanup)", line)]
            multi_stages = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_MULTI_DEPLOY_STAGE:(binary-verify|admission|all-live|all-traffic|xray-cleaned|awg-cleaned|wg-cleaned|durable-all-live|durable-all-traffic|durable-checkpoint|durable-handoff|durable-cleaned)", line)]
            print("Guest joint stages:", ", ".join(multi_stages), flush=True)
            print("Guest Xray stages:", ", ".join(xray_stages), flush=True)
            print("Guest AmneziaWG stages:", ", ".join(awg_stages), flush=True)
            print("Guest WireGuard stages:", ", ".join(wg_stages), flush=True)
            print("Guest Docker stages:", ", ".join(docker_stages), flush=True)
            print("Guest SSH stages:", ", ".join(stages), flush=True)
            print("Guest SSH failures:", ", ".join(failures), flush=True)
            events = [line.decode("ascii") for line in lines if re.fullmatch(
                rb"WNT_SSH_EVENT:(password-accepted|password-rejected|session-start|session-close|session-denied|pam-error|connection-closed|fatal)", line)]
            print("Guest SSH events:", ", ".join(events[-50:]), flush=True)
        # Report only fixed categories from boot logs, never lines from
        # cloud-init (which can include seed material).
        console = folder / "serial.log"
        if console.is_file():
            with console.open("rb") as stream:
                stream.seek(max(0, console.stat().st_size - 1048576))
                tail = stream.read(1048576)
            for label, marker in (("cloud-final", b"cloud-final.service"),
                                  ("cloud-init-finished", b"Cloud-init v."),
                                  ("runcmd-error", b"Failed to run module scripts_user"),
                                  ("emergency", b"emergency mode")):
                if marker in tail:
                    print("Guest boot marker:", label, flush=True)



if __name__ == "__main__":
    main()
