#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
exec >/dev/ttyS1 2>&1
stage=entry
trap 'status=$?; if [ "$status" -ne 0 ]; then printf "WNT_SSH_FAIL:%s:%s\\n" "$stage" "$status"; fi' EXIT
mark() {
    stage="$1"
    printf "WNT_SSH_STAGE:%s\\n" "$stage"
}
mark entry
[ "$#" = 1 ] || { [ "$#" = 2 ] && [ "$2" = admin ]; }
mode="${2:-seeded}"
case "$1" in *[!0-9a-f]*|"") exit 1 ;; esac
[ "${#1}" = 32 ]
[ "$(id -u)" = 0 ]
[ "$(cat /etc/wnt-docker-bootstrap-lab)" = disposable-cloud-vm-v1 ]
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
mark account
# Explicitly apply the one-use hash supplied by the private cloud seed.
# Cloud-init versions differ in account update semantics.
[ -f /run/wnt-lab-password.hash ]
[ ! -L /run/wnt-lab-password.hash ]
[ "$(stat -c '%u:%a' /run/wnt-lab-password.hash)" = 0:600 ]
chpasswd -e < /run/wnt-lab-password.hash
rm -f -- /run/wnt-lab-password.hash
passwd -u wntlab >/dev/null
# No hash or account details printed. Require a usable password and
# no forced expiry on first login in this disposable guest only.
[ "$(passwd -S wntlab | awk '{print $2}')" = P ]
chage -E -1 -I -1 -m 0 -M 99999 wntlab
mark sudo
# Prove the installer is not pre-provisioned in this guest.
for name in install-docker.sh ssh-bootstrap.sh; do
    [ ! -e "/usr/local/lib/wnt-docker-lab/$name" ]
    [ ! -L "/usr/local/lib/wnt-docker-lab/$name" ]
done
visudo -c >/dev/null
runuser -u wntlab -- sudo -n -- /usr/bin/true
if [ "$mode" = admin ]; then
    for name in receive-bootstrap.py delivery-manifest.json; do
        [ ! -e "/usr/local/lib/wnt-docker-lab/$name" ]
        [ ! -L "/usr/local/lib/wnt-docker-lab/$name" ]
    done
    [ "$(runuser -u wntlab -- sudo -n -- /usr/bin/id -u)" = 0 ]
else
    [ "$(stat -c '%u:%a' /usr/local/lib/wnt-docker-lab/receive-bootstrap.py)" = 0:700 ]
    [ "$(stat -c '%u:%a' /usr/local/lib/wnt-docker-lab/delivery-manifest.json)" = 0:600 ]
    if runuser -u wntlab -- sudo -n -- /usr/bin/id >/dev/null 2>&1; then
        exit 1
    fi
fi
mark sshd
# Socket activation may not have created the runtime directory yet.
install -d -o root -g root -m 0755 /run/sshd
/usr/sbin/sshd -t
settings="$(/usr/sbin/sshd -T -C user=wntlab,host=localhost,addr=10.0.2.2)"
for line in 'passwordauthentication yes' 'authenticationmethods password' \
    'permitrootlogin no' 'permitemptypasswords no' 'allowusers wntlab' \
    'allowtcpforwarding no' 'allowagentforwarding no' 'x11forwarding no' \
    'maxsessions 2'; do
    printf '%s\n' "$settings" | grep -Fxq "$line"
done
mark restart
systemctl restart ssh.service
systemctl is-active --quiet ssh.service
systemd-run --quiet --unit=wnt-ssh-lab-journal --property=RuntimeMaxSec=3600 \
    /bin/sh /usr/local/lib/wnt-docker-lab/ssh-journal-categories.sh
systemctl is-active --quiet wnt-ssh-lab-journal.service
mark package-idle
# Only this disposable guest: avoid scheduled APT jobs racing the
# installation. Do not interrupt a running package transaction.
systemctl stop apt-daily.timer apt-daily-upgrade.timer
attempt=0
while systemctl is-active --quiet apt-daily.service ||
      systemctl is-active --quiet apt-daily-upgrade.service; do
    attempt=$((attempt+1))
    [ "$attempt" -le 120 ]
    sleep 2
done
mark ready
printf 'WNT_SSH_READY:%s\n' "$1"
