# Master Docker bootstrap: clean Ubuntu VM laboratory

This is the first actual Docker installation gate, independent of the
AmneziaWG container CI. It is not wired into Master or callable over SSH.
The fixed script requires a lab marker, explicit environment approval,
root, QEMU/KVM virtualization and Ubuntu 24.04 x86-64. The marker is
supplied only by the disposable CI NoCloud seed. These are laboratory
guards, not a production authorization mechanism.

The script uses a bounded exclusive flock, refuses unrecognized existing
Docker installations when docker.io is absent, installs the distro
docker.io package using APT with unauthenticated repositories/packages
disallowed, enables and starts the service, and verifies the local Unix
socket daemon and systemd service. A second invocation must preserve
the installed package version and running daemon PID. No curl-to-shell,
global upgrade, Docker prune, existing data deletion or production
credential is involved.

CI boots a clean Ubuntu cloud image after verifying Canonical's signed
SHA256SUMS against the Ubuntu cloud-image keyring from the runner's signed
distribution packages. It creates a disposable qcow2 overlay and NoCloud
seed with no SSH passwords or keys. QEMU runs as the runner user with KVM
if available, otherwise software emulation. User-mode networking permits
outbound package downloads; no host ports are forwarded. The guest has
its own Docker daemon and filesystem. CI requires a fresh install,
an idempotent second invocation, and execution of a nonroot read-only
network-none test container imported from a distro static busybox binary,
with no registry pull. A per-run marker is emitted to serial only after
all checks succeed, and the guest powers off. Host CI installs the VM
harness packages, not Docker. No production VPS is modified.

The cloud image and package versions are verified but resolved at run
time, not release-pinned. A failed VM is discarded; this is not a tested
production rollback or an SSH deployment mechanism. Production still
requires independently verified host identity, fresh inventory, per-host
transaction lock, review/confirmation binding, supported OS matrix,
package and service recovery, firewall and route policy, immutable
VPN bundles and live traffic tests. The test must actually pass CI
before claiming the bootstrap works.

Reference:
https://ubuntu.com/docs/public-images/public-images-how-to/verify-image-checksum/
