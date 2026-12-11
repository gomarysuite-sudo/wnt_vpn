# Mandatory WNT VPN Master self-hosted deployment

## Acceptance criterion

On a supported clean VPS the authenticated administrator enters the IP,
SSH login and password (port 22 by default), verifies the host key on
first contact and selects protocols. Master performs installation without
manual shell commands. Display progress and explicit failure/retry states.
Only verified operational protocols become available to authorized users.
The initial deployment is not successful merely because Docker exists
or a catalog record was created.

## Upstream reference

Use the pinned Amnezia revision
83932d654fab005ced49f0b5e75ee6404b15f6a1. Relevant source:

- client/core/controllers/selfhosted/installController.cpp: setupContainer
  checks sudo, package-manager lock, Docker and ports, prepares host,
  builds/runs/configures containers, configures firewall, starts service.
- client/core/utils/selfhosted/sshSession.cpp and sshClient.cpp: SSH transport.
- client/server_scripts/install_docker.sh: package-manager-specific installation.
- client/server_scripts/wireguard, awg, openvpn, xray, ipsec and other
  protocol directories: upstream Dockerfiles and scripts.
- client/core/installers and client/core/configurators: protocol-specific state.

Use upstream behavior and reviewed components rather than blindly executing
the upstream script sequence. Some upstream steps remove containers/volumes
or use mutable base images (e.g. WireGuard Dockerfile's Alpine 3.15 base).
Review version pinning, license, dependencies and migration/rollback before
adapting those steps. Preserve identities on update; no destructive reinstall
by default.

## Implementation gates

1. SSH preflight (this PR): Master-only screen, literal IP, default SSH port,
   independently verified SHA256 host-key fingerprint, local password auth,
   root/noninteractive sudo, OS/architecture and Docker CLI detection. Initial
   candidates Ubuntu 22.04/24.04 and Debian 12/13 x86_64/aarch64; actual deployment
   support must be confirmed by installation tests. No Docker daemon or port
   availability check yet. Real encrypted loopback SSH transport tests with a
   fixture response; no real VPS or package installation.
2. Reviewed immutable deployment bundle and isolated Linux lab: signed/pinned
   dependencies, Docker package preconditions, package locks, resource and port
   checks, install Docker only when absent, create namespaced managed resources,
   validate rollback, repeat install idempotently. Never remove unrelated
   containers or overwrite existing installations. No unrestricted remote
   command execution. Start with WireGuard, then AmneziaWG, OpenVPN and Xray,
   followed by the remaining selected upstream protocols.
3. Protocol-specific setup/health gates: generate secrets on node, retain
   configuration securely, verify actual handshake/traffic and appropriate
   firewall/routing rules; reject port or subnet conflicts. Test reboot and
   interrupted install. Keep a versioned per-node protocol manifest.
4. Enroll node identity and mutually authenticated WNT agent; no initial SSH
   password stored in catalog or uploaded to Control Server. If future SSH
   access is required, ask again or implement an explicitly approved local
   secret store. Track installation status independently from catalog status.
5. Register installed/verified protocol endpoints, then enable user grants.
   Never auto-enable an unverified endpoint; reconcile incomplete registration.
6. Connect Master wizard to the full tested sequence, including progress,
   safe cancellation, redacted diagnostic details and retry/recovery.
   Verify a clean disposable VM with all selected containers, then real
   authorized VPS testing only with explicit operator approval.

## Security and scope

Host-key mismatch stops before authentication. User credentials are held only
in Master process memory for the operation; Python/Tk cannot guarantee secure
memory erasure. No secrets in command arguments, logs, controller requests or
Git. Do not change firewall, SSH, package manager or Docker until the approved
installer plan is separately reviewed and tested. Root or noninteractive sudo
is the first supported privilege model; password-requiring sudo and DNS
hostnames are future compatibility work, not silently bypassed.

No production deployment, package installation, VPN container, working
installer or public release is implemented by preflight alone.


## Mandatory compatibility and safety admission gate

Do not allow an administrator to select arbitrary combinations of protocol,
engine, flow, security and transport. A typed, versioned profile describes
each complete combination; unknown fields or profile IDs are rejected.
For initial rollout the recommended *planned* selection is AmneziaWG
UDP/51821, VLESS RAW/REALITY/Vision TCP/443, and WireGuard UDP/51820.
The WireGuard Docker lab is evidence for its isolated container traffic
only, not a released VPS installation package. Other combinations are
candidates, not supported installation choices.

The Master deployment plan editor checks immediately after each selection
or port edit. Shared TCP ports conflict; shared UDP ports conflict; TCP
and UDP on the same numeric port are separate bindings. Reserve the actual
administrative SSH port, both IKEv2 ports and TCP/UDP bindings where a
profile needs both. Do not silently relocate a port, remove an existing
service, or switch to weaker security to resolve a conflict. Alternative
VLESS, OpenVPN and user SSH profiles are mutually exclusive in the first
installer revision even if ports differ. This is a conservative WNT
implementation limit, not a claim that multiple instances are impossible.
Initial rollout is capped at three profiles per VPS; increase this only
after capacity and coexistence tests.

The pure review function also accepts host resource and occupied-listener
facts. Its provisional admission budget is 512 MiB available RAM plus 256
MiB per profile, 2048 MiB available disk plus 1024 MiB per profile, and one
vCPU per two profiles rounded up. These are deliberately conservative
planning-policy placeholders, not measured protocol resource requirements.
The editor does not yet collect these facts from SSH. Unknown inventory
blocks execution. A valid preview does not authorize deployment:
every current profile remains gated by reviewed installation bundles and
health tests, and the Deploy control is disabled.

Before enabling execution, the actual installer MUST independently
recompute this gate against authenticated fresh host facts, not trust
an editable client-side review or readiness flag. Hold a per-host
deployment lock, reserve ports, check IPv4/IPv6 socket binds, Docker
published ports, all internal dependencies, subnet/route overlaps, kernel
capabilities, package locks, disk and memory capacity. Compare existing
managed manifests and preserve unrelated containers. Bind the confirmed
plan to the actual host identity and pinned bundle digests. If any fact
changes, stop and require a new review. Never continue blindly or offer
a force-install override for incompatible settings. On partial failure
stop the sequence, preserve existing working services and roll back only
resources owned by the current installation transaction. Verify each
protocol's actual traffic and security policy before catalog activation.

User SSH tunnels must use dedicated restricted identities, never
administrative VPS credentials or shell access. SSH TLS/WSS/HTTP2/QUIC
and alternative VLESS transports are candidates requiring separate
implementation and compatibility/security verification; no transport is
claimed supported merely because it appears in the planning catalog.


### Read-only live inventory review

The authenticated Master SSH preflight now requests a fixed Linux inventory
command after host-key verification. It reads MemAvailable, CPU count,
available space on the root filesystem and Docker storage (the lower
available value), TCP/UDP local sockets, and local system Docker daemon
container port reservations and published ports, including stopped
containers. Docker is accessed via the explicit local Unix socket, not an
environment-selected remote context. No raw process names, container
configuration, passwords, private keys or arbitrary shell inputs are
returned. Incomplete/malformed/oversized data and failed probes block review.
The command requires root or non-interactive sudo and existing OS tools.
The editor displays a snapshot for the scanned VPS, reserves its actual
SSH port, and recalculates conflicts when the administrator edits choices.

This is not a trusted complete admission scan or an execution permit:
other/rootless container runtimes, firewall/NAT rules, network namespaces,
cgroup limits, inode exhaustion, filesystem quotas, subnet/route overlaps
and concurrent changes are not established by this snapshot. No attempt is
made to start or repair an unavailable Docker daemon. Installation remains
disabled. A future executor must refresh all required inventory under
the host deployment lock and check bundle-specific prerequisites.
CI tests SSH transport separately using a bounded fixture response and
runs the actual fixed command on the disposable Linux runner with
temporary bound loopback TCP/UDP sockets. No real VPS is provisioned.
