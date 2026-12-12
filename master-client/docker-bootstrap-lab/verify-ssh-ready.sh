#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
exec >/dev/ttyS1 2>&1
[ "$#" = 1 ]
case "$1" in *[!0-9a-f]*|"") exit 1 ;; esac
[ "${#1}" = 32 ]
[ "$(id -u)" = 0 ]
[ "$(cat /etc/wnt-docker-bootstrap-lab)" = disposable-cloud-vm-v1 ]
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
printf '%s\n' 'WNT_SSH_STAGE:account'
# No hash or account details printed. Require a usable password and
# no forced expiry on first login in this disposable guest only.
[ "$(passwd -S wntlab | awk '{print $2}')" = P ]
chage -E -1 -I -1 -m 0 -M 99999 wntlab
printf '%s\n' 'WNT_SSH_STAGE:sudo'
runuser -u wntlab -- sudo -n -- /usr/bin/true
if runuser -u wntlab -- sudo -n -- /usr/bin/id >/dev/null 2>&1; then
    exit 1
fi
printf '%s\n' 'WNT_SSH_STAGE:sshd'
/usr/sbin/sshd -t
settings="$(/usr/sbin/sshd -T -C user=wntlab,host=localhost,addr=10.0.2.2)"
for line in 'passwordauthentication yes' 'authenticationmethods password' \
    'permitrootlogin no' 'permitemptypasswords no' 'allowusers wntlab' \
    'allowtcpforwarding no' 'allowagentforwarding no' 'x11forwarding no'; do
    printf '%s\n' "$settings" | grep -Fxq "$line"
done
systemctl restart ssh.service
systemctl is-active --quiet ssh.service
printf '%s\n' 'WNT_SSH_STAGE:ready'
printf 'WNT_SSH_READY:%s\n' "$1"
