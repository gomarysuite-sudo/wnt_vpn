#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly GIT_TERMINAL_PROMPT=0
mkdir -p .awg-lab-source
for spec in 'engine amneziawg-go 1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11' 'tools amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843'; do
  read -r dir name sha <<< "$spec"
  git init ".awg-lab-source/$dir"
  git -C ".awg-lab-source/$dir" -c credential.helper= fetch --depth 1 "https://github.com/amnezia-vpn/$name.git" "$sha"
  git -C ".awg-lab-source/$dir" checkout --detach FETCH_HEAD
done
set -euo pipefail
test "$(git -C .awg-lab-source/engine rev-parse HEAD)" = 1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11
test "$(git -C .awg-lab-source/tools rev-parse HEAD)" = ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
mkdir -m 700 "$RUNNER_TEMP/wnt-awg-bin"
go version
(cd .awg-lab-source/engine && go mod verify && go build -trimpath -o "$RUNNER_TEMP/wnt-awg-bin/amneziawg-go" .)
make -C .awg-lab-source/tools/src -j2
install -m 700 .awg-lab-source/tools/src/wg "$RUNNER_TEMP/wnt-awg-bin/awg"
sha256sum "$RUNNER_TEMP/wnt-awg-bin/amneziawg-go" "$RUNNER_TEMP/wnt-awg-bin/awg"
set -euo pipefail
test -c /dev/net/tun
net="$(stat -Lc '%i' /proc/self/ns/net)"
mnt="$(stat -Lc '%i' /proc/self/ns/mnt)"
python_bin="$(command -v python)"
sudo -n unshare --mount --net --propagation private -- /bin/sh -eu -c '
  mount -t tmpfs -o mode=0755,size=16m tmpfs /run
  exec /usr/bin/env GITHUB_ACTIONS=true WNT_AWG_LAB=1 "$1" server-agent/awg-lab/traffic.py "$2" "$3" "$4" "$5"
' sh "$python_bin" "$RUNNER_TEMP/wnt-awg-bin/amneziawg-go" "$RUNNER_TEMP/wnt-awg-bin/awg" "$net" "$mnt"
export WNT_AWG_CONTAINER_LAB=1
docker info --format '{{.ServerVersion}}'
python server-agent/awg-lab/container_traffic.py "$RUNNER_TEMP/wnt-awg-bin"
