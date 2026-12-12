#!/bin/sh
# Executed only from the verified root-owned disposable CI staging directory.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[ "$#" = 0 ]
[ "$(id -u)" = 0 ]
[ -f /etc/wnt-docker-bootstrap-lab ]
[ ! -L /etc/wnt-docker-bootstrap-lab ]
[ "$(cat /etc/wnt-docker-bootstrap-lab)" = disposable-cloud-vm-v1 ]
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
bundle_dir="$(dirname -- "$0")"
[ -f "$bundle_dir/install-docker.sh" ]
[ ! -L "$bundle_dir/install-docker.sh" ]
exec 3>&1
exec </dev/null >/dev/ttyS1 2>&1
stage=bootstrap-lock
trap 'status=$?; if [ "$status" -ne 0 ]; then printf "WNT_SSH_FAIL:%s:%s\\n" "$stage" "$status"; fi' EXIT
exec 8>/run/lock/wnt-ssh-bootstrap-lab.lock
flock -w 30 8
export WNT_DOCKER_BOOTSTRAP_LAB=1
stage=bootstrap
printf '%s\n' 'WNT_SSH_STAGE:bootstrap'
# Use a bounded systemd transient unit for package work. Do not retain
# the SSH channel's receipt descriptor in APT or any daemon children.
# The unit inherits neither the interactive SSH session nor its stdin.
systemd-run --quiet --wait --pipe --collect \
    --unit=wnt-docker-bootstrap-lab \
    --property=RuntimeMaxSec=840 --property=TimeoutStopSec=15 \
    /usr/bin/env WNT_DOCKER_BOOTSTRAP_LAB=1 \
    /bin/sh "$bundle_dir/install-docker.sh" 3>&-
stage=verify-daemon
version="$(dpkg-query -W -f='${Version}' docker.io)"
pid="$(systemctl show docker.service -p MainPID --value)"
[ "$pid" -gt 1 ]
stage=container-test
printf '%s\n' 'WNT_SSH_STAGE:container-test'
if [ "$(dpkg-query -W -f='${db:Status-Status}' busybox-static 2>/dev/null || true)" != installed ]; then
    DEBIAN_FRONTEND=noninteractive timeout --kill-after=15s 180s apt-get -o DPkg::Lock::Timeout=120 \
        -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
        -o Acquire::AllowInsecureRepositories=false \
        -o APT::Get::AllowUnauthenticated=false --no-install-recommends -y install busybox-static 3>&-
fi
folder="$(mktemp -d)"
image=
docker_local() {
    /usr/bin/docker --host unix:///var/run/docker.sock "$@"
}
cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        printf "WNT_SSH_FAIL:%s:%s\\n" "$stage" "$status"
    fi
    if [ -n "$image" ]; then
        docker_local image rm "$image" || status=1
    fi
    rm -rf -- "$folder"
    exit "$status"
}
trap cleanup EXIT
install -m 0555 "$(command -v busybox)" "$folder/busybox"
image="$(tar -C "$folder" -cf - busybox | docker_local import -)"
printf '%s\n' "$image" | grep -Eq '^sha256:[0-9a-f]{64}$'
result="$(docker_local run --rm --pull never --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 \
    "$image" /busybox echo WNT_CONTAINER_OK)"
[ "$result" = WNT_CONTAINER_OK ]
docker_local image rm "$image"
image=
stage=receipt
printf 'WNT_SSH_BOOTSTRAP=1\nversion=%s\npid=%s\ncontainer=ok\n' "$version" "$pid" >&3
