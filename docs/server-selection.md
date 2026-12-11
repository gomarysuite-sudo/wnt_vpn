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
