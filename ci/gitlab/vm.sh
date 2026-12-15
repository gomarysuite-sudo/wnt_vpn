#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
case "${MODE:-}" in seeded|admin) ;; *) exit 2;; esac
if [[ "$MODE" == admin ]]; then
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
(cd .awg-lab-source/engine && go mod verify && go build -trimpath -o "$RUNNER_TEMP/wnt-awg-bin/amneziawg-go" .)
make -C .awg-lab-source/tools/src -j2
install -m 700 .awg-lab-source/tools/src/wg "$RUNNER_TEMP/wnt-awg-bin/awg"
sha256sum "$RUNNER_TEMP/wnt-awg-bin/amneziawg-go" "$RUNNER_TEMP/wnt-awg-bin/awg"
set -euo pipefail
umask 077
mkdir -m 700 "$RUNNER_TEMP/wnt-xray-bin"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --connect-timeout 20 --max-time 180 --max-filesize 16692690 \
  https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-64.zip \
  --output "$RUNNER_TEMP/wnt-xray-bin/release.zip"
python server-agent/xray-lab/fetch_core.py "$RUNNER_TEMP/wnt-xray-bin/release.zip" "$RUNNER_TEMP/wnt-xray-bin/xray"
sha256sum "$RUNNER_TEMP/wnt-xray-bin/xray"
rm -- "$RUNNER_TEMP/wnt-xray-bin/release.zip"
fi
python -m pip install -r master-client/requirements-ssh.txt
set -euo pipefail
umask 077
lab="$(mktemp -d "$RUNNER_TEMP/wnt-docker-vm.XXXXXXXX")"

base=https://cloud-images.ubuntu.com/noble/current
image=noble-server-cloudimg-amd64.img
for name in SHA256SUMS SHA256SUMS.gpg "$image"; do
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 20 --max-time 300 --max-filesize 2147483648 \
    "$base/$name" --output "$lab/$name"
done
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg "$lab/SHA256SUMS.gpg" "$lab/SHA256SUMS"
awk -v file="$image" '$2==file || $2=="*"file {print}' "$lab/SHA256SUMS" > "$lab/image.sum"
test "$(wc -l < "$lab/image.sum")" = 1
(cd "$lab" && sha256sum --strict -c image.sum)
qemu-img info --output=json "$lab/$image" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["format"]=="qcow2" and not v.get("backing-filename")'
qemu-img create -f qcow2 -F qcow2 -b "$lab/$image" "$lab/guest.qcow2" 16G
nonce="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
python3 master-client/docker-bootstrap-lab/make-seed.py "$lab" "$nonce"
cloud-localds "$lab/seed.img" "$lab/user-data" "$lab/meta-data"
acceleration=(-accel tcg,thread=multi -cpu max)
if test -r /dev/kvm && test -w /dev/kvm; then
  acceleration=(-accel kvm -cpu host)
fi
vm_status=0
timeout --kill-after=15s 28m qemu-system-x86_64 "${acceleration[@]}" -m 4096 -smp 2 \
  -display none -monitor none -serial "file:$lab/serial.log" -serial "file:$lab/bootstrap.log" -no-reboot \
  -drive "file=$lab/guest.qcow2,if=virtio,format=qcow2" \
  -drive "file=$lab/seed.img,if=virtio,format=raw,readonly=on" \
  -netdev user,id=guestnet -device virtio-net-pci,netdev=guestnet || vm_status=$?
if [ "$vm_status" -ne 0 ] || ! tr -d '\r' < "$lab/bootstrap.log" | grep -Fx "WNT_DOCKER_BOOTSTRAP_OK:$nonce"; then
  echo "Guest bootstrap failed; QEMU exit: $vm_status"
  if [ -f "$lab/bootstrap.log" ]; then
    echo "Guest installer diagnostic log:"
    tr -cd '\11\12\15\40-\176' < "$lab/bootstrap.log" | tr -d '\r' | tail -n 100 | cut -c 1-400 | sed 's/^/installer: /'
  fi
  if [ -f "$lab/serial.log" ]; then
    # Disposable VM only: bounded diagnostic tail; no artifacts or credentials.
    tr -cd '\11\12\15\40-\176' < "$lab/serial.log" | tr -d '\r' | tail -n 40 | cut -c 1-400 | sed 's/^/guest: /'
  fi
  exit 1
fi
echo "Verified clean VM Docker installation, idempotent rerun and isolated container execution."
mkdir -m 700 "$lab/ssh-guest"
WNT_SSH_BOOTSTRAP_LAB=1 python master-client/docker-bootstrap-lab/ssh_vm.py "$lab/$image" "$lab/ssh-guest" "$MODE"
