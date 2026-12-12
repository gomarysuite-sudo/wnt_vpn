# Master Docker bootstrap: clean Ubuntu VM laboratory

This is the first actual Docker installation gate, independent of the
AmneziaWG container CI. The first gate executes locally; the second exercises SSH delivery below.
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


## Actual SSH bootstrap gate

A second clean overlay of the same verified Ubuntu image runs a real
OpenSSH server with a disposable user and password. QEMU forwards only
a dynamically chosen host loopback port to guest SSH. The guest host
Ed25519 key is generated offline and provisioned through the private
NoCloud seed; the expected fingerprint is derived independently before
connection. The seed includes a disposable host private key and password
hash, is never published, and is destroyed with the guest. The user's sudo
rules are limited to true and a fixed root-owned bundle receiver with
no arguments. No general sudo or Docker socket group is granted.

The host-side harness first rejects an intentionally incorrect host pin,
then uses the existing Master read-only SSH preflight against the actual
guest. It requires a clean supported system without Docker. The separate
lab-only SSH executor accepts only the fixed command on literal loopback,
checks the pinned host fingerprint before password authentication, bounds
execution time and output, and accepts only a strict successful receipt
containing the package version and running daemon PID. The client streams exactly two base64-encoded scripts in a bounded JSON
object over authenticated SSH stdin. The guest initially contains neither
script. A root-owned, independently seeded manifest pins both SHA-256
digests. The receiver checks the whole envelope, exact names, duplicate
keys, canonical base64, size limits and both digests before staging any
file in a private root-owned temporary directory. It rejects modified
bytes with an explicit failure receipt; Master preflight must still see
no Docker. Only the valid bundle can invoke the bootstrap and nonroot
isolated container smoke test. Temporary scripts are removed on exit. Master preflight must subsequently see Docker;
a second execution must preserve the version and daemon PID.

The existing local clean-VM gate remains mandatory. Only fixed diagnostic
stage labels from the SSH guest are printed, not raw cloud-init logs or
credentials. The VM is discarded even on failure. This does not enable
installation from the Master GUI, execution on real VPSs, arbitrary SSH
commands, production inventory locking or remote recovery. The receiver and trusted manifest are still preprovisioned in this test
fixture. The digest manifest is derived from the reviewed checkout at
CI time, not a separately signed release manifest. Production bootstrap
trust and delivery to an ordinary unprepared VPS remain subsequent gates.
The local validation tests do not require root or network access.


## Administrative SSH without preinstalled installer components

CI now requires two separate VM scenarios: the existing restricted
receiver fixture and an administrative account fixture. The second has
ordinary password-authenticated administrative sudo only in the disposable
VM. It contains neither installer script, receiver nor digest manifest
before SSH. The readiness check explicitly verifies their absence.
The test-only marker, account provisioning, SSH policy and diagnostics
remain in the cloud seed. Nothing in this scenario is an authorization
mechanism for production hosts.

The administrative client derives the digest allowlist from the reviewed
checkout and sends the fixed receiver source as one shell-quoted Python
argument over the host-key-pinned SSH session. Only the two script bytes
are supplied on stdin; the manifest is embedded in the separate fixed
command. No caller-supplied commands, paths or source are accepted by
the client helper. It still requires a literal loopback destination,
CI environment guards and explicit approval. The remote receiver checks
the disposable marker, VM type, absence of preinstalled components and
both digests, rejects altered content, and stages the verified scripts
under a private root directory. Both scenarios must independently prove
wrong host pin rejection, initial absence of Docker, tampered bundle
rejection without state change, real install and container run, and
idempotent rerun.

This approach trusts the already-authorized administrative client and
reviewed checkout; it does not establish a separately signed release
chain. Ordinary VPS support, sudo password prompts, root login workflow,
production authorization and confirmation binding, remote recovery,
VPN bundles and Master GUI remain unimplemented. Both VM jobs must pass
before this new administrative installation path is considered verified.


## First VPN deployment after administrative bootstrap

After the existing two successful bootstrap executions in admin mode,
the client sends a fixed reviewed WireGuard deployment laboratory program
over the same host-key-pinned SSH transport. It uses a bounded systemd
unit and requires a distinct exact success receipt. The seeded restricted
sudo mode retains its previous tests unchanged.

The new guest gate uses a per-host advisory lock and checks both real
IPv4/IPv6 UDP socket availability and Docker's configured and live port
bindings, including stopped containers. It also checks all enumerated
route tables and Docker IPAM subnets for overlap with the fixed
documentation-range test networks. An occupied socket and a stopped
container deliberately reserving UDP 51820 must block admission. This is
a laboratory inventory, not an atomic reservation against unrelated
processes or a complete firewall/policy-routing audit.

The guest installs authenticated distribution WireGuard tools, requires
the kernel module, resolves the official Ubuntu container base to its
digest for this run, and builds the test image. It creates a labeled
limited-capability read-only container and a bridge. The server publishes
UDP 51820 only on the guest loopback; QEMU does not forward this port
outside the guest. The guest host test peer uses only a narrow test
route. The server container has its default route removed. Ephemeral
WireGuard keys stay in the guest and are never logged. Actual bidirectional
ping, both peer handshakes and nonzero encrypted transfer counters are
required. After peer removal tunnel ping must fail while underlay
connectivity and the server container remain alive. An unrelated stopped
sentinel container must remain unchanged during the exercise.

Cleanup removes only the created interface and recorded labeled Docker
resources, checks restoration of the initial container and network ID
sets and verifies port release. No prune or deletion of shared base
images. A failed VM is discarded; package installation and module loading
are not rolled back. The container bridge is not a production egress
firewall. This gate does not establish a public listener, forwarding to
the Internet, persistent server configuration or a real Windows/Android
client, and uses a fixed WireGuard profile rather than accepting arbitrary
deployment selections. The official image digest and packages still
resolve per run. Production execution remains disabled until its own
authorization, inventory, rollback and health requirements are satisfied.


## AmneziaWG deployment after WireGuard

The administrative VM job additionally builds the same upstream userspace
engine and tools revisions as the standalone AWG laboratory:
amneziawg-go 1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11 and
amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843. The runner
checks both checkout identities, verifies Go modules and records binary
SHA-256 digests. These are reviewed source pins, not stable-release or
reproducible-build attestations.

After the WireGuard gate has fully cleaned up, the SSH client sends a
fixed AWG receiver/deployment program with an embedded exact binary
size/digest manifest and streams the two binaries through SSH stdin.
The guest checks the exact framing, SHA-256, Linux AMD64 ELF header,
size limits and absence of trailing data before installation. It stages
the files privately and uses the existing per-protocol VM admission
pattern for UDP 51821, routes and Docker IPAM. The container runs the
userspace engine with only the TUN device, restricted network
capabilities, read-only filesystem and private UAPI tmpfs. The guest
client runs the same verified userspace engine; both use fixed AWG test
parameters previously verified in the standalone laboratory. CI
requires real traffic, matching parameters, nonzero counters, peer
revocation, underlay survival and resource cleanup. Only the guest
loopback UDP port is published. No AWG kernel module is installed.

This is sequential testing, not simultaneous multi-protocol deployment.
The per-protocol locks do not yet constitute a shared production
transaction lock. The fixed parameters are interoperability fixtures,
not a production obfuscation policy. No real VPS, persistent VPN
configuration, public traffic, firewall enforcement, independent
release signatures or Master GUI activation is authorized. The new
gate must pass CI before claiming it works.


## Xray deployment after WireGuard and AmneziaWG

The admin VM job now retrieves the same pinned Xray v26.10.31 archive
as the standalone Xray lab. The existing archive verifier enforces
the reviewed exact archive size, SHA-256 and executable format. The
SSH command composes the two reviewed local modules (VPS fixture
profile and guest deployment) and embeds the verified executable
size and digest. The binary is streamed through authenticated SSH
stdin, revalidated and privately staged in the guest.

Admission checks TCP 443 on both IPv4 and IPv6 and configured Docker
bindings, including stopped containers. It checks all enumerated
route tables and Docker IPAM against 192.0.2.8/29. A scratch image
contains only the verified executable. A nonroot read-only server
container with no added capabilities or devices publishes guest
loopback TCP 443 to internal TCP 18443. A private config is mounted
read-only. The guest verifies the container network namespace and
removes its default route; the local cover TLS fixture and synthetic
HTTP sink listen only on the dedicated bridge gateway. The client
uses the loopback published endpoint, not the container address.
The test requires authenticated nonce-bearing HTTP traffic, refusal
of incorrect UUID and REALITY key, successful traffic again, and
an unchanged unrelated sentinel. No public target is contacted by
the test traffic. Cleanup removes recorded owned resources and
checks actual TCP listener reacquisition (allowing TIME_WAIT only
after the test).

This is a third sequential VM deployment gate, not simultaneous
deployment or persistent service installation. The existing
standalone traffic fixture uses a different topology. Passing that
fixture alone is not evidence that the new VM bridge path works.
No public VPS, production cover destination, independent release
signature, Internet forwarding, persistent configuration, production
firewall or Master GUI activation is authorized.


## Joint deployment gate

The admin VM now runs the same three deployment exercises as nested
lifecycles in one authenticated SSH transaction instead of three
sequential commands. All individually callable guest entry points and
the joint entry point use the same advisory host lock. The joint
receiver validates all three pinned-build binary payloads before
admission, checks nonoverlapping bridge and tunnel CIDRs, distinct
TCP/UDP listeners, fresh route/Docker/socket inventory and provisional
RAM/disk/CPU budgets. AWG uses bridge 192.0.2.16/29 and tunnel
198.51.100.4/30; WG and Xray retain their existing networks.

While WG and AWG remain running, the Xray server and valid client
exercise the published TCP endpoint. The joint callback repeats real
bidirectional WG and AWG traffic and authenticated Xray HTTP traffic
while all three server containers are live. Individual negative
identity/revocation tests remain mandatory. After Xray cleanup both
tunnels must still pass; after AWG cleanup WG must still pass.
Nested finally blocks unwind in reverse order, with the original
ownership and inventory checks. The host requires the exact four
success receipts and a successful command exit. Fixed stage markers
are the only diagnostic output. Unit tests cover framing, disjoint
CIDRs, conflicts and modeled error unwinding.

The lock covers the VPN deployment exercise, not unrelated host
processes or the earlier Docker bootstrap. Admission is not an
atomic kernel reservation. Real simultaneous execution and resource
cleanup need CI confirmation; modeled error unwinding does not prove
recovery after a hard process kill or daemon failure. Services remain
ephemeral, loopback-published, test-only and default-route-restricted.
Production transaction persistence, signed authorization, arbitrary
profile selection, durable rollback, forwarding and GUI execution
remain disabled.
