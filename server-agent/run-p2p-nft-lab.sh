#!/bin/sh
# Explicit opt-in; no package installation, host firewall changes or CI dispatch.
set -eu
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "Disposable GitHub CI runner required" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Root required inside disposable runner" >&2; exit 1; }
cd "$(dirname "$0")"
test -x /usr/sbin/nft
test -x /usr/sbin/ip
WNT_HOST_NETNS="$(stat -Lc '%i' /proc/self/ns/net)"
export WNT_HOST_NETNS
export WNT_P2P_NFT_LAB=1
export PYTHONPATH="$PWD"
# --net leaves the parent namespace untouched; --fork waits for test exit.
exec unshare --net --fork -- python3 -m pytest -q tests/test_p2p_nft_real.py
