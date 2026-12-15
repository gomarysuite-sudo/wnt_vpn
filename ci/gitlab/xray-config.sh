#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
set -euo pipefail
lab_dir="$(mktemp -d "$RUNNER_TEMP/wnt-xray.XXXXXXXX")"
trap 'rm -rf -- "$lab_dir"' EXIT
curl --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --max-filesize 16692690 \
  --connect-timeout 15 --max-time 120 \
  --output "$lab_dir/core.zip" \
  https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-64.zip
python server-agent/xray-lab/fetch_core.py "$lab_dir/core.zip" "$lab_dir/xray"
host_ns="$(stat -Lc '%i' /proc/self/ns/net)"
python_bin="$(command -v python)"
sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" \
  --clear-groups --no-new-privs -- env GITHUB_ACTIONS=true \
  WNT_XRAY_CONFIG_LAB=1 WNT_HOST_NETNS="$host_ns" \
  "$python_bin" server-agent/xray-lab/config_check.py "$lab_dir/xray"
sudo -n unshare --net -- /bin/sh -eu -c '
  /usr/sbin/ip link set lo up
  exec /usr/bin/setpriv --reuid "$1" --regid "$2" --clear-groups --no-new-privs -- /usr/bin/env GITHUB_ACTIONS=true WNT_XRAY_CONFIG_LAB=1 WNT_HOST_NETNS="$3" "$4" server-agent/xray-lab/traffic_check.py "$5"
' sh "$(id -u)" "$(id -g)" "$host_ns" "$python_bin" "$lab_dir/xray"
