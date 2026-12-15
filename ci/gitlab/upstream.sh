#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
export GIT_TERMINAL_PROMPT=0
python -m unittest discover -s upstream-baseline -p 'test_*.py' -v
set -eu
source_dir="$RUNNER_TEMP/amnezia-source"
git init "$source_dir"
git -C "$source_dir" -c credential.helper= fetch --depth 1 https://github.com/amnezia-vpn/amnezia-client.git 83932d654fab005ced49f0b5e75ee6404b15f6a1
git -C "$source_dir" checkout --detach FETCH_HEAD
git -C "$source_dir" remote add origin https://github.com/amnezia-vpn/amnezia-client.git
git -C "$source_dir" -c credential.helper= submodule update --init --recursive --depth 1
python upstream-baseline/audit.py "$RUNNER_TEMP/amnezia-source"
