"""Read-only deployment preflight on an explicitly authorized server.

No installation, upload, forwarding, remote shell input, or credential
storage. Only the reviewed constant command is ever sent to the server.
"""
import base64
import hashlib
import hmac
import ipaddress
import re
import socket
import threading
import time
from dataclasses import dataclass

from .api import ApiError

PROBE = r"""export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
printf 'kernel=%s\n' "$(uname -s)"
printf 'arch=%s\n' "$(uname -m)"
printf 'uid=%s\n' "$(id -u)"
sed -n 's/^ID=/os=/p;s/^VERSION_ID=/version=/p' /etc/os-release
if [ "$(id -u)" = 0 ] || (command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1); then printf 'privileged=yes\n'; else printf 'privileged=no\n'; fi
if command -v docker >/dev/null 2>&1; then printf 'docker=yes\n'; else printf 'docker=no\n'; fi
if command -v apt-get >/dev/null 2>&1; then printf 'apt=yes\n'; else printf 'apt=no\n'; fi
"""
MAX_OUTPUT = 8192
# SSH setup may be slow on emulated or heavily loaded hosts. The
# watchdog still imposes one hard bound; no automatic reconnect/auth retry.
SESSION_TIMEOUT = 25
PREFLIGHT_WATCHDOG = 55
INVENTORY_WATCHDOG = 80
SUPPORTED = {("ubuntu", "24.04"), ("ubuntu", "22.04"), ("debian", "12"), ("debian", "13")}


@dataclass(frozen=True)
class Preflight:
    os: str
    version: str
    architecture: str
    privilege_ready: bool
    docker_present: bool
    supported: bool

    @property
    def ready_for_review(self):
        return self.supported and self.privilege_ready


def _target(host, port):
    try:
        if not isinstance(host, str) or "%" in host:
            raise ValueError()
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError()
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError()
        return str(address), port
    except (ValueError, TypeError):
        raise ApiError("Enter an explicit server IP and valid SSH port") from None


def _fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


def _parse(blob):
    try:
        fields = {}
        for line in blob.decode("ascii").splitlines():
            key, value = line.split("=", 1)
            if key in fields:
                raise ValueError()
            fields[key] = value.strip('"')
        if set(fields) != {"kernel", "arch", "uid", "os", "version", "privileged", "docker", "apt"}:
            raise ValueError()
        if not all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", value) for value in fields.values()):
            raise ValueError()
        if not re.fullmatch(r"[0-9]{1,10}", fields["uid"]):
            raise ValueError()
        if any(fields[k] not in ("yes", "no") for k in ("privileged", "docker", "apt")):
            raise ValueError()
        supported = (fields["kernel"] == "Linux" and fields["arch"] in ("x86_64", "aarch64")
                     and (fields["os"], fields["version"]) in SUPPORTED and fields["apt"] == "yes")
        return Preflight(fields["os"], fields["version"], fields["arch"],
                         fields["privileged"] == "yes", fields["docker"] == "yes", supported)
    except (ValueError, UnicodeError):
        raise ApiError("Invalid SSH preflight response") from None


def probe(host, port, username, password, expected_fingerprint, *, confirmed=False, inventory=False):
    """Authenticate only after matching an independently verified host fingerprint."""
    if confirmed is not True:
        raise ApiError("Explicit server ownership and preflight approval required")
    target = _target(host, port)
    if type(inventory) is not bool:
        raise ApiError("Invalid SSH probe mode")
    if inventory:
        from .host_inventory import INVENTORY_PROBE, MAX_INVENTORY, parse_inventory
        command, limit, parser = INVENTORY_PROBE, MAX_INVENTORY, parse_inventory
    else:
        command, limit, parser = PROBE, MAX_OUTPUT, _parse
    if (not isinstance(username, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", username)
            or not isinstance(password, str) or not 1 <= len(password) <= 1024
            or not isinstance(expected_fingerprint, str)
            or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", expected_fingerprint)):
        raise ApiError("Valid SSH credentials and trusted SHA256 fingerprint required")
    try:
        import paramiko
    except ImportError:
        raise ApiError("Install Master SSH dependencies before preflight") from None
    sock = transport = channel = watchdog = None
    phase = "connect"
    try:
        sock = socket.create_connection(target, timeout=8)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = 8
        transport.auth_timeout = 8
        watchdog = threading.Timer(INVENTORY_WATCHDOG if inventory else PREFLIGHT_WATCHDOG, transport.close)
        watchdog.daemon = True
        watchdog.start()
        phase = "host identity"
        transport.start_client(timeout=8)
        if not hmac.compare_digest(_fingerprint(transport.get_remote_server_key()), expected_fingerprint):
            raise ApiError("SSH host key mismatch; no password was sent")
        phase = "authentication"
        transport.auth_password(username, password, fallback=False)
        if not transport.is_authenticated():
            raise ApiError("SSH authentication rejected")
        phase = "session"
        channel = transport.open_session(timeout=SESSION_TIMEOUT)
        channel.settimeout(8)
        phase = "preflight command"
        channel.exec_command(command)
        channel.shutdown_write()
        output = bytearray()
        discarded = 0
        deadline = time.monotonic() + (30 if inventory else 10)
        while True:
            if channel.recv_ready():
                output.extend(channel.recv(4096))
            if channel.recv_stderr_ready():
                discarded += len(channel.recv_stderr(4096))
            if len(output) + discarded > limit:
                raise ApiError("SSH preflight response exceeded limit")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                if channel.recv_exit_status() != 0:
                    raise ApiError("SSH preflight command failed")
                return parser(bytes(output))
            if time.monotonic() >= deadline:
                raise ApiError("SSH preflight timed out")
            time.sleep(0.02)
    except ApiError:
        raise
    except paramiko.ChannelException as error:
        # RFC 4254 channel-open failure codes; never propagate peer text.
        reasons = {1: "administratively prohibited", 2: "connection failed",
                   3: "unknown channel type", 4: "resource shortage"}
        raise ApiError("SSH session refused: " + reasons.get(error.code, "unknown reason")) from None
    except paramiko.AuthenticationException:
        raise ApiError("SSH password authentication rejected or timed out") from None
    except (OSError, EOFError, ValueError, paramiko.SSHException) as error:
        category = ("timeout" if isinstance(error, TimeoutError) else
                    "connection closed" if isinstance(error, EOFError) else
                    "SSH transport error" if isinstance(error, paramiko.SSHException) else
                    "network or protocol error")
        raise ApiError("SSH preflight failed during " + phase + " (" + category + "); verify network, credentials and host identity") from None
    finally:
        if watchdog is not None:
            watchdog.cancel()
        # A peer may close immediately after delivering a valid exit status.
        # Cleanup must not mask the validated result or the original failure.
        for resource in (channel, transport, sock):
            if resource is not None:
                try:
                    resource.close()
                except (OSError, EOFError, paramiko.SSHException):
                    pass
