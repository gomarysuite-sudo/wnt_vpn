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
