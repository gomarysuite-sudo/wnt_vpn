"""Read-only snapshot for deployment review, not permission to install."""
import json
import re
from dataclasses import dataclass

from .api import ApiError
from .deployment_plan import HostFacts
from .ssh_preflight import PROBE, Preflight, _parse

# The command never accepts interpolated user input. Do not collect process
# names, container names, environment variables, configurations or secrets.
INVENTORY_PROBE = "set -eu\n" + PROBE + r"""
as_root() {
    if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n -- "$@"; fi
}
as_root true </dev/null
mem=$(awk '$1 == "MemAvailable:" {print int($2/1024); n++} END {if(n!=1)exit 1}' /proc/meminfo)
cpu=$(nproc)
root_disk=$(df -Pk / | awk 'NR==2 {print int($4/1024); n++} END {if(n!=1)exit 1}')
printf 'inventory=1\nram_mib=%s\ncpu_count=%s\nroot_disk_mib=%s\n' "$mem" "$cpu" "$root_disk"
sockets=$(as_root ss -H -a -n -t -u </dev/null)
printf '%s\n' "$sockets" | awk 'NF {
    if ($1!="tcp" && $1!="udp") exit 1
    n=split($5,a,":"); p=a[n]
    if (p !~ /^[0-9]+$/ || p<1 || p>65535) exit 1
    print "socket=" $1 "/" p
}'
if command -v docker >/dev/null 2>&1; then
    # Inspect the local system daemon only, not a configured remote context.
    local_docker() {
        as_root env -u DOCKER_HOST -u DOCKER_CONTEXT docker --host unix:///var/run/docker.sock "$@"
    }
    docker_root=$(local_docker info --format '{{.DockerRootDir}}')
    [ -n "$docker_root" ] && [ -d "$docker_root" ]
    docker_disk=$(df -Pk "$docker_root" | awk 'NR==2 {print int($4/1024); n++} END {if(n!=1)exit 1}')
    ids=$(local_docker ps -aq --no-trunc)
    count=0
    for cid in $ids; do
        case "$cid" in *[!0-9a-f]*|'') exit 1;; esac
        [ "${#cid}" = 64 ] || exit 1
        count=$((count+1))
        [ "$count" -le 128 ] || exit 1
        bindings=$(local_docker inspect --type container --format '{{json .HostConfig.PortBindings}}' "$cid")
        published=$(local_docker inspect --type container --format '{{json .NetworkSettings.Ports}}' "$cid")
        printf 'binding=%s\npublished=%s\n' "$bindings" "$published"
    done
    printf 'docker_disk_mib=%s\ncontainers=%s\ndaemon=local\n' "$docker_disk" "$count"
else
    [ ! -S /var/run/docker.sock ]
    docker_disk=$(df -Pk /var/lib | awk 'NR==2 {print int($4/1024); n++} END {if(n!=1)exit 1}')
    printf 'docker_disk_mib=%s\ncontainers=0\ndaemon=absent\n' "$docker_disk"
fi
printf 'inventory_end=1\n'
"""

MAX_INVENTORY = 65536


@dataclass(frozen=True)
class Inventory:
    preflight: Preflight
    facts: HostFacts
    container_count: int
    docker_daemon: str


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _published(raw):
    obj = json.loads(raw, object_pairs_hook=_unique_pairs)
    if obj is None:
        return set()
    if not isinstance(obj, dict):
        raise ValueError()
    found = set()
    for key, entries in obj.items():
        match = re.fullmatch(r"([0-9]{1,5})/(tcp|udp)", key)
        if not match or not 1 <= int(match[1]) <= 65535:
            # Unknown protocol, range or shape: refuse incomplete inventory.
            raise ValueError()
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise ValueError()
        for row in entries:
            if (not isinstance(row, dict) or set(row) != {"HostIp", "HostPort"}
                    or not isinstance(row["HostIp"], str)
                    or not isinstance(row["HostPort"], str)
                    or not re.fullmatch(r"[0-9]{1,5}", row["HostPort"])
                    or not 1 <= int(row["HostPort"]) <= 65535):
                raise ValueError()
            found.add((match[2], int(row["HostPort"])))
    return found


def parse_inventory(blob):
    try:
        if not isinstance(blob, bytes) or not 1 <= len(blob) <= MAX_INVENTORY:
            raise ValueError()
        lines = blob.decode("ascii").splitlines()
        start = lines.index("inventory=1")
        if lines[-1] != "inventory_end=1":
            raise ValueError()
        preflight = _parse(("\n".join(lines[:start]) + "\n").encode("ascii"))
        if not preflight.ready_for_review:
            raise ApiError("Host prerequisites not met")
        fields = {}
        occupied = set()
        counts = {"binding": 0, "published": 0}
        for line in lines[start+1:-1]:
            key, value = line.split("=", 1)
            if key == "socket":
                match = re.fullmatch(r"(tcp|udp)/([0-9]{1,5})", value)
                if not match or not 1 <= int(match[2]) <= 65535:
                    raise ValueError()
                occupied.add((match[1], int(match[2])))
            elif key in counts:
                counts[key] += 1
                occupied.update(_published(value))
            else:
                if key in fields:
                    raise ValueError()
                fields[key] = value
        numeric = {"ram_mib", "cpu_count", "root_disk_mib", "docker_disk_mib", "containers"}
        if set(fields) != numeric | {"daemon"}:
            raise ValueError()
        for field in numeric:
            if not re.fullmatch(r"[0-9]{1,12}", fields[field]):
                raise ValueError()
        ram, cpu, root, disk, count = (int(fields[k]) for k in (
            "ram_mib", "cpu_count", "root_disk_mib", "docker_disk_mib", "containers"))
        daemon = fields["daemon"]
        if (cpu < 1 or max(ram, cpu, root, disk) > 2**40 or not 0 <= count <= 128
                or counts != {"binding": count, "published": count}
                or daemon != ("local" if preflight.docker_present else "absent")
                or (daemon == "absent" and count != 0)):
            raise ValueError()
        return Inventory(preflight, HostFacts(ram, min(root, disk), cpu, frozenset(occupied)),
                         count, daemon)
    except (ValueError, UnicodeError, IndexError, TypeError, RecursionError):
        raise ApiError("Incomplete or invalid VPS inventory; deployment blocked") from None
