# WNT VPN: IP, DNS, IPv6 and reconnect leak-prevention acceptance plan

**Status: acceptance criteria only. No client-side mitigation is implemented or verified by this document.**

## Security invariant

When **Strict Privacy Mode** is enabled, no unapproved application traffic may leave through a non-VPN interface, from the moment the connection attempt begins until the user explicitly disables Strict Privacy Mode. This includes VPN startup, network changes, tunnel failure, system sleep/resume, engine replacement and application crashes. The control-plane API is not the VPN data plane and does not provide this enforcement.

Only explicitly configured tunnel bootstrap traffic to the authorized VPN endpoint is excepted. DNS needed to resolve that endpoint must be pinned or carried through an explicitly designed, minimal bootstrap policy. **Never temporarily enable unrestricted internet while a VPN engine is restarting.**

## Required implementation mechanisms

### Windows

1. Build fail-closed Windows Filtering Platform (WFP) policy in a privileged, separately signed service, independent from GUI and tunnel engine processes.
2. Install firewall policy **before** starting DNS resolution or the VPN engine; permit only approved VPN endpoint sockets and the established tunnel interface. Validate outbound IPv4 **and IPv6**.
3. Preserve WFP restrictions across engine crashes, GUI crashes, sleep/resume and network changes. Handle reboot and service recovery without exposing an unprotected interval. Avoid locking out DNS needed to reach the pinned VPN endpoint.
4. Enforce DNS inside the protected path (including Windows multi-homed DNS behavior). Prevent non-tunnel DNS UDP/TCP/53 and DNS-over-TLS/853; account for DoH/QUIC and applications that intentionally use custom resolvers. Do not claim universal DoH/WebRTC anonymity without device/browser integration tests.
5. Apply split-tunnel exceptions only when explicitly selected; clearly warn that excluded applications expose their real IP. Strict privacy test runs **must disable split-tunnel bypass**.
6. Ensure firewall rules are removed only upon an explicit user action, using an authenticated privileged operation.

### Android

1. Use Android VpnService with properly established IPv4 and IPv6 routes and DNS settings (as supported by the selected tunnel engine), no unintended per-app exclusions.
2. Surface the OS settings for **Always-on VPN** and **Block connections without VPN**. App-level connection state alone is not equivalent to OS lockdown.
3. Respect OS lockdown restrictions and test VPN startup, crash and network roaming while lockdown is enabled. No claim of leak-free operation when the OS permits non-VPN traffic.
4. Clearly describe the consequences of per-app bypass and unsupported IPv6 behavior. Test battery optimization and process termination behavior.

## Test methodology

Test on real Windows 11 hosts and real Android devices with SIM/mobile + Wi-Fi, connected to a controlled test LAN and a test VPN server. Run an independent packet capture **outside** the client on the physical gateway, not merely a client-internal packet log. Monitor both IPv4 and IPv6, DNS, QUIC/UDP, TCP, WebRTC STUN and traffic during brief transitions. Never collect browsing history or user identity in test telemetry.

Compare the following: the physical interface egress capture, the intended tunnel endpoint, public IPv4/IPv6 as seen by dedicated test endpoints, DNS resolver actually used, and the application's firewall/tunnel state. Use fresh random test domains and endpoints, not browser caches.

### Mandatory cases

| ID | Scenario | Required outcome in strict mode |
|---|---|---|
| LP-01 | Clean connect from disconnected client | No arbitrary cleartext egress before tunnel is up |
| LP-02 | Unplug/drop VPN endpoint or kill VPN engine | Other application traffic is blocked immediately |
| LP-03 | Kill GUI process while privileged service remains | Fail-closed policy remains active |
| LP-04 | Sleep/resume and Windows fast startup/reboot | No unintended physical-interface egress |
| LP-05 | Wi-Fi to Ethernet, Wi-Fi to mobile, airplane mode | No non-tunnel egress during transition |
| LP-06 | IPv6-only and dual-stack networks, then VPN without IPv6 | No native IPv6 bypass; block unsupported IPv6 |
| LP-07 | DNS A/AAAA, IPv4/IPv6 and multi-homed resolver changes | No DNS queries to unapproved physical-interface resolver |
| LP-08 | DNS-over-TLS and common custom DoH/QUIC clients | Document supported policy; no unapproved egress from strict mode |
| LP-09 | Browser WebRTC STUN with IPv4/IPv6 | Public non-VPN IP must not be exposed; local address privacy is a separate browser-level question |
| LP-10 | Reconnect and authorized Amnezia↔sing-box/XRay fallback | WFP/VpnService lockdown never disengages between engines |
| LP-11 | Cascade entry/exit failure | Never fall back to direct non-VPN traffic or silently drop a required cascade hop |
| LP-12 | Split tunneling deliberately enabled | Excluded app traffic matches explicit selection; warn of real-IP exposure |
| LP-13 | Timeouts, malicious config, unavailable bootstrap DNS | Fail closed without relaxing VPN/firewall policy |
| LP-14 | Two simultaneous adapters and captive portal | No bypass; portals may require explicit user choice, not silent allowance |
| LP-15 | Native app crash, service restart and OS VPN revoke | Record OS limitations; no false claim of complete lockdown |

## Evidence and gate

For every OS/engine combination store: exact client/engine/driver versions, OS build, firewall/lockdown configuration, test script revision, redacted packet capture excerpts, test duration, expected vs actual observations, test device type and a reproducibility note. All packet captures must be created with dedicated test traffic, never real users' traffic.

**Release is blocked** if any strict-mode test reveals native public IPv4/IPv6 or unauthorized DNS egress, or if coverage for the target OS/engine is missing. A green backend CI is not evidence that these protections work.

## Developer integration checkpoints

- Define a uniform engine lifecycle and explicit firewall state machine; verify atomicity during handoff.
- Implement a watchdog independently of UI and engine.
- Add protected-connectivity probes only through the tunnel after establishment.
- Test the plan against all supported combinations before publicly claiming IP leak protection.
- Do not use blanket statements like “100% anonymous” or promise protection against browser fingerprinting, GPS/location disclosure or application-layer identity.
