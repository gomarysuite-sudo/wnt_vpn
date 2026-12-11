#!/bin/sh
# Laboratory bootstrap only. Deliberately unavailable to the Master UI.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
umask 077

[ "${WNT_DOCKER_BOOTSTRAP_LAB:-}" = 1 ]
[ "$(id -u)" = 0 ]
[ -f /etc/wnt-docker-bootstrap-lab ]
[ ! -L /etc/wnt-docker-bootstrap-lab ]
[ "$(cat /etc/wnt-docker-bootstrap-lab)" = disposable-cloud-vm-v1 ]
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ]
[ "$(uname -m)" = x86_64 ]

exec 9>/run/lock/wnt-docker-bootstrap-lab.lock
flock -w 30 9
installed() {
    [ "$(dpkg-query -W -f='${db:Status-Status}' docker.io 2>/dev/null || true)" = installed ]
}
if ! installed; then
    # Refuse unknown Docker installations rather than replacing them.
    ! command -v docker >/dev/null 2>&1
    [ ! -e /var/run/docker.sock ]
    [ ! -e /etc/docker/daemon.json ]
    for package in docker-ce docker-ce-cli containerd.io podman-docker; do
        [ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" != installed ]
    done
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::AllowInsecureRepositories=false \
        -o Acquire::AllowDowngradeToInsecureRepositories=false \
        -o APT::Get::AllowUnauthenticated=false \
        -o Acquire::Retries=2 update
    apt-get -o DPkg::Lock::Timeout=120 \
        -o Acquire::AllowInsecureRepositories=false \
        -o APT::Get::AllowUnauthenticated=false \
        --no-install-recommends -y install docker.io
fi
installed
[ -x /usr/bin/docker ]
systemctl enable --now docker.service
systemctl is-active --quiet docker.service
systemctl is-enabled --quiet docker.service
[ -S /var/run/docker.sock ]
[ -n "$(/usr/bin/docker --host unix:///var/run/docker.sock info --format '{{.ServerVersion}}')" ]
printf '%s\n' 'Docker bootstrap verified on disposable VM'
