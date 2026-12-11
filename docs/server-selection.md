# User server selection and availability

Windows and Android must offer Automatic (best available server) and manual
server selection. Automatic is the recommended default after the user has
approved applicable connection and probe policies. No geographic location
permission is required for latency-based recommendations.

Display the region, measured delay in ms, probe type, availability status,
measurement freshness and recommended eligible server. Unknown, stale and
unreachable-by-this-probe are distinct states. An ICMP timeout is not proof
that a VPN endpoint is offline; UDP VPN protocols must not be tested by
assuming their UDP port accepts TCP. TCP connection time is not ICMP RTT
and cannot be compared directly to a different probe method. A successful
probe does not verify a VPN handshake or usable tunneled traffic.

The initial pure Windows-client selection policy consumes a caller-supplied
current list of authorized policy-compatible server IDs and comparable
measurements from the same local network generation. At most 50 nodes
per batch; three samples each, 3000 ms maximum per sample, 60 second freshness.
At least two successes are required. Rank three successful samples before
two, then by median delay and stable server UUID. Unknown or stale samples
are excluded; if there is no eligible measured node, return no recommendation.
These are provisional conservative product defaults, not measured optimal
thresholds. No network probe or connection is executed by the ranking module.

Before shipping, add reviewed protocol-aware probe adapters with bounded
concurrency, rate limits and cancellation. Obtain endpoints only from
current authenticated catalog grants, not arbitrary probe targets.
Before tunnel establishment, direct probes can expose the client's source
IP to the authorized node; disclose this and honor explicit probe policy.
While connected, use only permitted paths and never disable or bypass
kill switch, DNS/IPv6 rules or split/cascade policy to measure latency.
Do not transmit passwords, tokens, private keys or browsing data.
Keep latency history local by default, invalidate on network change and
logout, avoid GPS collection and background polling by default.

Recheck account/device/server authorization and policy before any connection
or fallback. Verify native tunnel state, handshake where applicable and
actual data path via trusted controlled endpoints before Connected.
Unavailable latency results do not authorize a weaker transport or a
different region/cascade. Manual selection is respected; no silent automatic
switch while a healthy user-selected connection is active. Future health
monitoring and hysteresis must avoid reconnect loops.

Implement equivalent Kotlin policy and parity tests, Windows/Android probe
adapters, user UI, authorized endpoint delivery, and actual tunnel health
checks as subsequent gates. No live probes, recommendation UI, automatic
connection or Android implementation are included in this initial module.


## Protocol-specific availability

The current catalog has separate server IDs for protocol endpoints, not
a physical VPS grouping or signed profile version registry. The planned UI
groups endpoints by node and displays availability for each compatible
protocol/transport/engine. Do not equate geographic proximity or ICMP
response with availability of all protocols on the same host.

The protocol-health review separates not_checked, stale,
transport_reachable, handshake_verified, data_path_verified, probe_failed,
policy_blocked and unsupported. A probe failure is scoped to the particular
profile and current network, not proof of a server outage. Rank verified
profiles using comparable authenticated probe latency, not raw port checks.
An unverified fast endpoint must not outrank a slower verified data path
in the verified recommendation. If no verified result exists, show
unverified candidates separately for a permitted connection attempt,
not a verified recommendation or Connected state.

The policy module binds both health observations and latency samples to
an exact profile version ID, server ID and protocol. Future signed profile
delivery must bind that ID to endpoint, port, transport, engine, server
identity and routing/security constraints. No such registry is introduced
by this PR. Only current authorized compatible profile versions are
considered. Old profile, network and stale evidence are excluded.
The caller must invalidate state on account/device/session changes.

Protocol adapters must distinguish:
- WireGuard/AmneziaWG: reachability hints are not success; use the engine's
  authenticated peer handshake and controlled in-tunnel data check.
- VLESS/REALITY, TLS transports, OpenVPN and IKEv2: use verified protocol
  identity/authentication and a controlled data check through that engine.
  A TCP connect, TLS connection or open port alone is insufficient.
- Optional future SSH and QUIC-based profiles: implement only after
  dedicated compatibility, authentication, UDP/routing and leak tests.

Run checks only against authorized nodes with approved device credentials
and reviewed adapters, under the existing routing/kill-switch policy.
Do not start parallel system VPN connections or send unauthenticated
probe packets merely to infer success. Probe timeouts, concurrency and
cancellation must be bounded. Actual native probes and trusted profile
issuance remain separate implementation gates. The tests use synthetic
observations solely to verify policy, not to assert protocol availability.


## Isolated WireGuard protocol-health integration

The Linux kernel traffic laboratory now executes a client-side health
adapter in the existing disposable client network namespace. The adapter
requires explicit laboratory approval, root outside PID 1's network
namespace, the exact three lab interfaces, no IPv4/IPv6 default route,
the expected direct route to 198.51.100.1, the expected peer public key
and the exact /32 allowed IP. It runs three bounded ICMP probes over
labwg1, reads actual RTT, and requires at least two successful samples,
a nonzero recent handshake and increasing receive/transmit counters for
the expected peer. A cached handshake or static counter is insufficient.

The existing disposable controller/agent integration test passes the
observations through the client ranking policy before and after signed
peer removal. The peer must no longer receive a verified recommendation
after removal even with a deliberately stale grant list. A fresh revoked
grant list also excludes it. The underlying link is checked separately.
No public endpoints or production credentials are used.

This is Linux laboratory evidence only, not a released Windows or Android
adapter. Ephemeral profile version IDs and the isolated topology are
provided by the test harness; the production authenticated profile
registry, controlled probe endpoint, session binding, actual platform
routing/kill-switch enforcement and multi-protocol comparisons are
still required. The laboratory authenticated-probe measurement denotes
ICMP RTT carried over this verified WireGuard path, not a universally
comparable measure of all VPN protocols.
