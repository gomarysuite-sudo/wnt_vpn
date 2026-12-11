#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
trap 'sync; systemctl poweroff' EXIT
[ "$#" = 1 ]
case "$1" in *[!0-9a-f]*|"") exit 1 ;; esac
[ "${#1}" = 32 ]
! command -v docker >/dev/null 2>&1
[ "$(dpkg-query -W -f='${db:Status-Status}' docker.io 2>/dev/null || true)" != installed ]
export WNT_DOCKER_BOOTSTRAP_LAB=1
/bin/sh /usr/local/lib/wnt-docker-lab/install-docker.sh
version="$(dpkg-query -W -f='${Version}' docker.io)"
pid="$(systemctl show docker.service -p MainPID --value)"
[ "$pid" -gt 1 ]
/bin/sh /usr/local/lib/wnt-docker-lab/install-docker.sh
[ "$(dpkg-query -W -f='${Version}' docker.io)" = "$version" ]
[ "$(systemctl show docker.service -p MainPID --value)" = "$pid" ]
# Install only the distro's static test executable; no registry pull needed.
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 \
    -o APT::Get::AllowUnauthenticated=false --no-install-recommends -y install busybox-static
folder="$(mktemp -d)"
cp "$(command -v busybox)" "$folder/busybox"
image="$(tar -C "$folder" -cf - busybox | /usr/bin/docker --host unix:///var/run/docker.sock import -)"
case "$image" in sha256:*) ;; *) exit 1 ;; esac
[ "$(/usr/bin/docker --host unix:///var/run/docker.sock run --rm --pull never \
    --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user 65532:65532 "$image" /busybox echo WNT_CONTAINER_OK)" = WNT_CONTAINER_OK ]
/usr/bin/docker --host unix:///var/run/docker.sock image rm "$image"
rm -rf -- "$folder"
printf 'WNT_DOCKER_BOOTSTRAP_OK:%s\n' "$1" > /dev/ttyS0
