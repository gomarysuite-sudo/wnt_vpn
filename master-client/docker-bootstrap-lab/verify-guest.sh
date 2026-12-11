#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
stage=initial
finish() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        printf 'WNT_DOCKER_FAIL:%s:%s\n' "$stage" "$status" > /dev/ttyS1
        if [ "$stage" = bootstrap ] || [ "$stage" = rerun ]; then
            journalctl -u docker.service -u containerd.service --no-pager -n 40 > /dev/ttyS1 2>&1 || true
        fi
    fi
    sync
    systemctl poweroff
    exit "$status"
}
trap finish EXIT
exec >/dev/ttyS1 2>&1
mark() {
    stage="$1"
    printf 'WNT_DOCKER_STAGE:%s\n' "$stage"
}
[ "$#" = 1 ]
case "$1" in *[!0-9a-f]*|"") exit 1 ;; esac
[ "${#1}" = 32 ]
mark clean-check
if command -v docker >/dev/null 2>&1; then
    exit 1
fi
[ "$(dpkg-query -W -f='${db:Status-Status}' docker.io 2>/dev/null || true)" != installed ]
export WNT_DOCKER_BOOTSTRAP_LAB=1
mark bootstrap
/bin/sh /usr/local/lib/wnt-docker-lab/install-docker.sh
version="$(dpkg-query -W -f='${Version}' docker.io)"
pid="$(systemctl show docker.service -p MainPID --value)"
[ "$pid" -gt 1 ]
mark rerun
/bin/sh /usr/local/lib/wnt-docker-lab/install-docker.sh
[ "$(dpkg-query -W -f='${Version}' docker.io)" = "$version" ]
[ "$(systemctl show docker.service -p MainPID --value)" = "$pid" ]
mark busybox-install
# Install only the distro's static test executable; no registry pull needed.
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 \
    -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
    -o Acquire::AllowInsecureRepositories=false \
    -o APT::Get::AllowUnauthenticated=false --no-install-recommends -y install busybox-static
mark container-test
folder="$(mktemp -d)"
# The guest uses umask 077. Explicit mode is required so UID 65532
# can execute the binary inside the imported image.
install -m 0555 "$(command -v busybox)" "$folder/busybox"
[ "$(stat -c %a "$folder/busybox")" = 555 ]
image="$(tar -C "$folder" -cf - busybox | /usr/bin/docker --host unix:///var/run/docker.sock import -)"
case "$image" in sha256:*) ;; *) exit 1 ;; esac
result="$(/usr/bin/docker --host unix:///var/run/docker.sock run --rm --pull never \
    --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user 65532:65532 "$image" /busybox echo WNT_CONTAINER_OK)"
[ "$result" = WNT_CONTAINER_OK ]
/usr/bin/docker --host unix:///var/run/docker.sock image rm "$image"
rm -rf -- "$folder"
mark completed
printf 'WNT_DOCKER_BOOTSTRAP_OK:%s\n' "$1" > /dev/ttyS1
