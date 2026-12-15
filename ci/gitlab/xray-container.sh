#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
export WNT_XRAY_CONTAINER_LAB=1
set -euo pipefail
docker info --format '{{.ServerVersion}}'
lab_dir="$(mktemp -d "$RUNNER_TEMP/wnt-xray-container.XXXXXXXX")"
trap 'rm -rf -- "$lab_dir"' EXIT
curl --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --max-filesize 16692690 \
  --connect-timeout 15 --max-time 120 \
  --output "$lab_dir/core.zip" \
  https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-64.zip
python server-agent/xray-lab/container_check.py "$lab_dir/core.zip"
python server-agent/xray-lab/container_traffic.py "$lab_dir/core.zip"
