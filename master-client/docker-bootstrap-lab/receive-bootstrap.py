#!/usr/bin/python3 -I
"""Fixed guest-only receiver. Never accept arbitrary scripts or paths."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

NAMES = ("install-docker.sh", "ssh-bootstrap.sh")
MAX_PAYLOAD = 32768
MAX_SCRIPT = 12288
MANIFEST = Path("/usr/local/lib/wnt-docker-lab/delivery-manifest.json")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def validated(payload, manifest):
    if (type(payload) is not bytes or not 1 <= len(payload) <= MAX_PAYLOAD
            or type(manifest) is not dict or set(manifest) != set(NAMES)):
        raise ValueError("Invalid installer envelope")
    obj = json.loads(payload.decode("ascii"), object_pairs_hook=unique)
    if type(obj) is not dict or set(obj) != set(NAMES):
        raise ValueError("Unexpected installer files")
    result = {}
    for name in NAMES:
        entry = obj[name]
        expected = manifest[name]
        if (type(entry) is not str or type(expected) is not str
                or not re.fullmatch(r"[a-f0-9]{64}", expected)):
            raise ValueError("Invalid installer metadata")
        data = base64.b64decode(entry, validate=True)
        if (not 1 <= len(data) <= MAX_SCRIPT
                or base64.b64encode(data).decode("ascii") != entry
                or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected)):
            raise ValueError("Installer digest mismatch")
        result[name] = data
    return result


def reject():
    print("WNT_DELIVERY_REJECTED", flush=True)
    return 2


def deadline(signum, frame):
    raise TimeoutError("Installer input timeout")


def main(*, embedded_manifest=None):
    if len(sys.argv) != 1 or os.geteuid() != 0:
        return reject()
    os.umask(0o077)
    marker = Path("/etc/wnt-docker-bootstrap-lab")
    if marker.is_symlink() or marker.read_text().strip() != "disposable-cloud-vm-v1":
        return reject()
    virt = subprocess.run(["/usr/bin/systemd-detect-virt"], capture_output=True,
                          timeout=5, check=False, env=ENV)
    if virt.returncode or virt.stdout.strip() not in (b"qemu", b"kvm"):
        return reject()
    # The allowlist comes from the root-owned CI seed or the reviewed
    # administrative client command, never from its uploaded envelope.
    try:
        if any((MANIFEST.parent / name).exists() or (MANIFEST.parent / name).is_symlink()
               for name in NAMES):
            raise ValueError("Unexpected preinstalled bootstrap")
        if embedded_manifest is None:
            info = MANIFEST.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 1024:
                raise ValueError("Untrusted manifest")
            manifest = json.loads(MANIFEST.read_text("ascii"), object_pairs_hook=unique)
        else:
            # This path is invoked only by the already privileged
            # administrative client. No on-disk receiver or manifest.
            for path in (MANIFEST, MANIFEST.parent / "receive-bootstrap.py"):
                if path.exists() or path.is_symlink():
                    raise ValueError("Guest has preinstalled delivery component")
            manifest = embedded_manifest
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(20)
        try:
            payload = sys.stdin.buffer.read(MAX_PAYLOAD + 1)
        finally:
            signal.alarm(0)
        files = validated(payload, manifest)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return reject()
    # Validate both complete files before creating any executable or
    # starting package work. No archives, client-selected paths or symlinks.
    with tempfile.TemporaryDirectory(prefix="wnt-bootstrap-", dir="/run") as directory:
        for name in NAMES:
            with (Path(directory) / name).open("xb") as stream:
                stream.write(files[name])
        print("WNT_DELIVERY_VERIFIED", flush=True)
        result = subprocess.run(["/bin/sh", str(Path(directory) / NAMES[1])],
                                stdin=subprocess.DEVNULL, env=ENV, check=False,
                                timeout=1120)
        return 0 if result.returncode == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError):
        sys.exit(1)
