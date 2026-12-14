# WNT VPN Platform — WHY NOT TEAM

Development baseline; no production binaries yet.

## Source baseline
- Amnezia client: https://github.com/amnezia-vpn/amnezia-client.git
- Pinned revision: 83932d654fab005ced49f0b5e75ee6404b15f6a1 (dev)
- Required recursive submodules: SortFilterProxyModel f2881493e42bd7b7d5b7abe804dad084dd610b71, amneziawg-apple bdaf0b337b85c815e1dc462505455155b6cdfe79, qtgamepad f72b3e0c6229d1622b6bc7f6a5ec5ccff83460eb, qtkeychain 7460df6a978669290de5b56c2d98b199b61c3f88.
- Source archive inspected; original working tree matches revision after normalizing Windows line endings and file modes. Dependencies and builds are not verified.

## Architecture
- WNT VPN Master: separate Windows administration client, login/password and MFA; manages VPN servers, users, devices, access, relay routes and support reports.
- WNT VPN User: separate Windows/Android client first; no SSH or server administration modules. Server catalog and individual device credentials from central API.
- WNT Control Server: proposed FastAPI/PostgreSQL control plane; RBAC, enrollment, revocation, audit, diagnostic reports, signed compatibility profiles.
- WNT Server Agent: proposed mutually authenticated management agent; privileged operations limited to explicitly approved actions.
- VPN traffic flows directly through authorized VPN nodes, not through the control plane.

## Required functionality
- Preserve supported upstream protocols, split tunneling, kill switch and WireGuard/AmneziaWG relay cascade.
- Smart Connection: classify failure, check real connectivity, try compatible alternative engines (sing-box/Xray where supported), IPv4/IPv6 fallback, then authorized alternative protocol/server. No silent downgrade of security, split tunneling, cascade or kill switch. Compare Hiddify behavior using reproducible tests.
- User server selection: Windows/Android show measured latency, availability and an automatic best-server recommendation within currently authorized, policy-compatible nodes. Prefer reliable fresh comparable probes, then lowest median delay. Manual selection remains available. ICMP/TCP reachability is not proof of VPN traffic; verify actual tunnel handshake and data path before reporting Connected. Never bypass routing/kill-switch policy for probes. See docs/server-selection.md.
- User-initiated diagnostics: preview, consent, structured allowlisted events, no raw keys/configs/tokens/passwords/browsing history. Bounded queue and retention; export; direct submission outside VPN only with explicit user approval. Administrator report analysis and signed, constrained compatibility profiles; no remote arbitrary code.
- Mandatory Amnezia-style one-click self-hosted deployment in WNT VPN Master: administrator enters server IP, SSH username/password (port defaults to 22), confirms independently verified host identity and selects supported protocols. Master automatically checks prerequisites, installs Docker when needed, deploys reviewed protocol containers, configures networking, enrolls WNT Server Agent, verifies health and registers the usable server. No SSH administration in WNT VPN User; no SSH password uploaded to Control Server. See docs/server-provisioning.md.
- Branding: supplied WHY NOT TEAM logo and dark/orange palette.
- Per-device credentials, access revocation, signed updates, backup, safe offline operation with bounded credential validity.

## Development gates
1. Reproduce pinned upstream build in CI without upstream private credentials; resolve dependency licensing and Conan availability.
2. Implement and test control API and strict user/admin authorization.
3. Integrate separate client targets and mandatory one-click server provisioning (SSH preflight, reviewed upstream deployment bundles, safe install/retry, agent enrollment, verified health and catalog activation).
4. Test tunnel traffic, DNS/IPv6 leaks, kill switch during fallback, split routing, relay routing, diagnostics redaction and revocation on real devices and VPS.
5. Produce signed installers only after tests. Keep GPL-3.0 corresponding-source obligations and third-party notices when distributing modified upstream software.

Full multi-hop with independent tunnel segments and mixed protocols is a separate later feature. Do not equate it with relay forwarding.

### Mandatory P2P / Torrent Control release gate

See [P2P traffic control requirements](docs/p2p-traffic-control.md). Desired per-server policy does not prove node enforcement.
