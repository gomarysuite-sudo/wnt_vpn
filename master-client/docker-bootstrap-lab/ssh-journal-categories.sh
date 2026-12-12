#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" = 0 ]
[ "$(cat /etc/wnt-docker-bootstrap-lab)" = disposable-cloud-vm-v1 ]
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
journalctl -u ssh.service -f -n 0 --no-pager -o cat | awk '
/Accepted password/ {print "WNT_SSH_EVENT:password-accepted"; fflush()}
/Failed password/ {print "WNT_SSH_EVENT:password-rejected"; fflush()}
/Starting session:|session opened/ {print "WNT_SSH_EVENT:session-start"; fflush()}
/Close session:|session closed/ {print "WNT_SSH_EVENT:session-close"; fflush()}
/no more sessions|session open refused|session.*denied/ {print "WNT_SSH_EVENT:session-denied"; fflush()}
/PAM.*error|PAM.*failure|pam_.*error/ {print "WNT_SSH_EVENT:pam-error"; fflush()}
/Connection closed|Disconnected from|Connection reset/ {print "WNT_SSH_EVENT:connection-closed"; fflush()}
/fatal:|error:.*session/ {print "WNT_SSH_EVENT:fatal"; fflush()}
' > /dev/ttyS1
