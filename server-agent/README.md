# WNT Server Agent — local signed removal prototype

This is **not** a production daemon, network service, VPS installer or integrated WNT Control Server agent. It provides one narrow security primitive for future integration: a locally operated, fail-closed **WireGuard/AmneziaWG live-peer removal** that requires a short-lived Ed25519-signed job.

The Control Server records desired `peer_intents` with `desired_action=remove`. **It does not yet sign or deliver jobs, and this agent does not poll the API or send acknowledgments.** This implementation does not add peers or handle traffic credentials, routes, DNS, provisioning or persistent tunnel config files.

## Local policy format

An operator provisions a trusted JSON file with exact server-ID to interface mapping, for example:

```json
{"version":1,"servers":{"00000000-0000-4000-8000-000000000001":{"interface":"awg0","tool":"/usr/bin/awg"}}}
```

Permitted executables are explicitly `/usr/bin/wg`, `/usr/local/bin/wg`, `/usr/bin/awg` and `/usr/local/bin/awg`. No paths, tool choices, interface names or command flags come from the signed job. The operator must install a verified, correctly licensed version of `wg` or `awg` and provision the interface independently. AmneziaWG tools support `awg show` and `awg set`.

Store this file and the pinned controller Ed25519 **public** key under root-managed directory with restrictive permissions. Maintain a separate state directory owned by root. Avoid writable/symlinked executable directories or privileged configuration. Local security review and systemd sandboxing are still required.

## Signed JSON message

```json
{
  "payload": {
    "version": 1,
    "intent_id": "00000000-0000-4000-8000-000000000002",
    "server_id": "00000000-0000-4000-8000-000000000001",
    "revision": 2,
    "action": "remove",
    "public_key": "BASE64_OF_32_BYTE_PUBLIC_KEY",
    "expires_at": 2000000000
  },
  "signature": "BASE64_OF_64_BYTE_ED25519_SIGNATURE"
}
```

The example values are placeholders, **not an executable job**. Signature input is the ASCII bytes of payload JSON encoded with sorted keys and separators `(',', ':')`, no whitespace. The Ed25519 private signing key must be held only by a trusted signer (which does not yet exist). The agent pins the corresponding public key locally, rejects unknown fields, duplicate JSON names, invalid base64, unsupported actions and expiry more than 5 minutes ahead. It records successfully applied intent revisions in a local SQLite database. It cannot execute shell commands or arbitrary file operations.

## Local invocation (not for production)

```bash
cd server-agent
python3 -m pip install -r requirements.txt
python3 -m wnt_agent.cli --policy /etc/wnt-agent/policy.json \
  --trusted-public-key /etc/wnt-agent/controller.pem \
  --job /run/wnt-agent/signed-removal.json \
  --state-db /var/lib/wnt-agent/state.sqlite
```

This **only verifies** a job; the default is dry-run. Adding `--apply` requires a privileged Linux invocation and may remove an existing live peer. Do not execute against real users or production interfaces without a reviewed rollout, backups, user notification and a safe rollback plan. No production execution has been done.

To verify code without a VPN server, run `python3 -m pytest -q`; tests use an in-memory fake `wg/awg` runner and temporary SQLite files.

## Guarantees and non-guarantees

- Supports **removal only**, never peer creation or changing allowed IPs.
- No network listener, SSH, shell, private key ingestion, or agent-issued arbitrary configuration.
- A command is accepted only with a valid Ed25519 signature and a locally allowlisted server ID and interface.
- A successful apply means the requested public key was absent from the **running** interface when checked.
- **Not durable across VPN service restart** if a separate persisted tunnel configuration re-adds peers. Persisted configuration reconciliation, independent verification, authenticated delivery, Control Server ACK and end-to-end revocation tests are still required.
- The local SQLite database is not a remote acknowledgement ledger. Loss of local state or time synchronization can affect replay/expiry checks. This prototype is not a substitute for production key-management or a security audit.


## Local restored-peer reconciliation (test stage)

The agent now maintains the removal ledger in a **private regular SQLite file**
(mode 0600) inside an **operator-owned directory without group/world access**
(mode 0700), rejecting symlinks and unsafe file modes before attempting
privileged operations. Older development ledgers created with broader
permissions are intentionally rejected; an operator must review and secure
them before they can be used again.

If an independent VPN config reload/restart restores a previously removed
peer, an operator may re-check all locally recorded signed removals:

    python3 -m wnt_agent.reconcile_cli \
      --policy /etc/wnt-agent/policy.json \
      --state-db /var/lib/wnt-agent/state.sqlite

By default this only reports counts. The optional privileged --apply
removes any reappeared peers from the **running** VPN interface, verifies
absence afterwards, and reports aggregate counts without printing keys.
Entries outside the local server/interface allowlist cause complete failure,
and the entire batch is validated before executing a privileged change.

**This is NOT continuous enforcement.** A peer can reconnect between manual
rechecks, or remain in persistent VPN configuration after reboot. Do not
configure an unattended service or claim durable revocation without real
VPS tests, config reconciler, startup ordering, daemon hardening and a
securely authenticated control channel. The local ledger must remain
trusted; loss/tampering of its contents can defeat the recheck.


## Outbound mTLS job pull — opt-in, development only

The agent now supports an **outbound-only** HTTPS client for retrieving one
short-lived **already Ed25519-signed** peer removal command. It does not expose
a network listener, start a daemon, add a peer, change live VPN state or apply
the fetched command automatically. A separate reviewed service must still
implement and secure the server endpoint.

The configured controller endpoint must be a strict HTTPS origin, with no
credentials, path, query or fragment. The client requests only
`GET /v1/agent/{SERVER_UUID}/next` and expects HTTP 204 (no job) or a bounded
JSON envelope (HTTP 200). It requires:

- A dedicated trusted certificate-authority file, NOT the system CA store;
- A local client certificate and owner-only client private key for **mutual TLS**;
- TLS hostname validation and a TLS 1.2+ connection;
- Zero redirects, disabled environment HTTP(S) proxies, a short timeout;
- An independent Ed25519 verification key pinned to the controller;
- A matching signed `server_id`, current expiration, `remove` action and strict schema.

The CA, client certificate and client private key must be files owned by the
invoking operator in a private directory; symlinks and unsafe file permissions
are rejected. This is intentionally conservative until service packaging and
privilege separation are designed.

### Manual test-only use

```bash
python3 -m wnt_agent.pull_cli \
  --controller https://controller.test.example:8443 \
  --server-id 00000000-0000-4000-8000-000000000001 \
  --ca-cert /etc/wnt-agent/private/controller-ca.pem \
  --client-cert /etc/wnt-agent/private/node-client.pem \
  --client-key /etc/wnt-agent/private/node-client-key.pem \
  --controller-signing-key /etc/wnt-agent/private/controller-job-pub.pem \
  --output /var/lib/wnt-agent/inbox/removal-job.json
```

The output is a newly created owner-only file and **never overwritten**.
Any fetched job must be separately reviewed and passed to the existing agent
CLI. No automatic apply flag is supported by this pull client.

### Security and integration blockers

This change implements **only the agent-side mTLS transport client**. There
is no production-ready controller endpoint, client certificate enrollment,
authentication/authorization binding certificate identity to a specific VPS,
automated controller signing, mTLS certificate rotation, network retry/queue
management, or automatic receipt delivery. Do not configure production DNS,
VPS access or privilege escalation based on this code. A test-only localhost
mTLS fixture generates disposable certificates and verifies that a client
certificate, dedicated CA and signed removal job are all required.

## Signed live-removal receipt upload (manual development only)

The optional upload CLI can now POST an **already locally signed** removal
receipt to the test-only Control Server mTLS dispatcher. The agent checks its
own protected receipt file and the expected VPS UUID before sending, uses the
same private CA/client TLS identity as its outbound job fetcher, and requires
a bounded matching HTTP 201 JSON acknowledgment.

    python3 -m wnt_agent.upload_cli \
      --controller https://localhost:8443 \
      --server-id SERVER_UUID \
      --ca-cert /etc/wnt-agent/private/controller-ca.pem \
      --client-cert /etc/wnt-agent/private/node-client.pem \
      --client-key /etc/wnt-agent/private/node-client-key.pem \
      --receipt /var/lib/wnt-agent/outbox/signed-result.json

The controller must independently have pinned the agent receipt-signing
**public Ed25519 key** to that VPS via its existing local operator CLI.
A matching mTLS client certificate alone is not sufficient. Duplicate receipt
imports, stale revisions and wrong node signatures are rejected.

This command **does not execute VPN commands**, run automatically, or prove
that a removed peer cannot return after tunnel restart. Both the fetch and
receipt endpoints remain localhost-only development prototypes.


## One-shot signed reconciliation (development test only)

A single manual command can now connect the existing **test-only loopback
control server** to the agent workflow:

1. Fetch an Ed25519-verified, short-lived, removal-only job over outbound mTLS.
2. Default to DRY RUN: validate the signed job and authorized local interface,
   but do not invoke WireGuard/AmneziaWG or write a receipt.
3. On explicit opt-in, require a trusted local private signing key, an
   owner-private local ledger, and an unused owner-private receipt output path
   **before** attempting any live peer change.
4. Remove the peer only from the allowed running interface via the existing
   authenticated, allowlisted removal primitive. Recheck live peer absence.
5. Sign an Ed25519 receipt, persist it locally before upload, and POST it over
   mTLS to the controller, accepting only a matching live-observation ACK.

There is NO background loop, no system service and no remote VPS support.
`run_once` rejects any controller origin other than **HTTPS localhost**.
Even successful test acknowledgements are labelled
`live_removal_observed_only`, never `permanently_revoked`.
The original signed command, private keys and tunnel configuration are
never uploaded as part of the receipt.

### Manual dry run

    python3 -m wnt_agent.cycle_cli \
      --controller https://localhost:8443 \
      --server-id SERVER_UUID \
      --ca-cert /private/controller-ca.pem \
      --client-cert /private/node-client.pem \
      --client-key /private/node-client-key.pem \
      --controller-signing-key /private/controller-job-signing-pub.pem \
      --policy /private/allowed-interfaces.json \
      --state-db /private/state/revocations.sqlite

Only on disposable localhost test interfaces, the privileged operator may
append these three arguments to enable one **signed removal** (never an add):

    --apply --i-understand-test-only \
      --node-receipt-key /private/node-receipt-signing-key.pem \
      --receipt-output /private/outbox/receipt-unique.json

The CLI refuses privileged execution without explicit approval and a local
root invocation. Keep keys owner-only and folders mode 0700. A new receipt
is created only once; the process never overwrites it.

If the live peer was removed but the server rejects an ACK or network
delivery fails, the locally saved signed receipt remains in the outbox for
**operator review and manual retry** through upload_cli. Do not retry
privileged removal automatically or discard the unsigned status.

### Known limits

This is only an integration test harness with a fake wg/awg runner in CI.
There is no production deployment, node lifecycle automation, unattended
retries, remote socket exposure, or durable persistent VPN config removal.
A peer could be restored by a VPN restart. Test on a disposable VPS and
perform a security review before designing any production reconciler.


## Persistent VPN peer configuration — offline candidate only

The live-interface reconciler can remove restored peers while it is running,
but a wg-quick/awg-quick restart may restore peers present in its persistent
config. This milestone adds an **offline, candidate-only** editor for
traditional [Interface] and [Peer] wg-quick/awg-quick files.

Its authorization input is the owner-protected local SQLite ledger created by
the **previously verified and successfully applied** signed removal command.
It cannot invent a new revoked key from a CLI argument or remove unrelated
peers. The operator must supply an exact local UUID-to-interface allowlist,
an existing <interface>.conf source, and an unused candidate path.

    python3 -m wnt_agent.persistent_plan_cli \
      --policy /private/agent/policy.json \
      --server-id SERVER_UUID \
      --state-db /private/state/removals.sqlite \
      --config /private/config/awg0.conf \
      --candidate /private/candidates/awg0-reviewed.conf

The source is **never overwritten or restarted**. The output is a new
owner-only file (mode 0600) in an owner-only directory (0700).
It retains the original interface PrivateKey, PresharedKeys, address,
hooks and all non-revoked peers verbatim. It may therefore contain
**highly sensitive private key material**. Never share, log, commit
or upload the generated candidate to the public internet.

The CLI reports only a status, server UUID, interface name, count of removed
[Peer] sections and SHA256 checksums for the input/candidate. No private
or public peer keys are printed.

Safety restrictions:
- Refuses malformed files, duplicate/missing peer public keys, unknown
  config sections, external include directives, overlong files and lines.
- Refuses SaveConfig=true or any non-false SaveConfig setting because
  wg-quick/awg-quick can overwrite file edits when taking the interface down.
- Refuses symlinked, group/world-readable or hardlinked source files and
  insecure source/output directories. Existing output is never overwritten.
- Refuses missing/corrupt signed-removal ledger records, unrelated server
  UUIDs, ambiguous duplicates and configurations with no target peers.
- No config installation, systemd restart, DNS, IPv6 or Kill Switch change.
  There is **no claim of durable VPN revocation at this stage**.

The operator must review the candidate and check the original file's
SHA256 against the reported checksum immediately before a separate, carefully
controlled installation. External config managers, parallel writes, service
restart order, SaveConfig and live-peer re-adds require independent tests.
This first implementation purposely does not install persistent changes on
a VPS or run any privileged command.


## Reviewed persistent candidate installation — LAB COPY only

A separate guarded installer now tests the next persistent-config step on
**disposable test copies**, not on the real /etc/wireguard or /etc/amnezia
configuration. Its CLI requires an owner-private sandbox under /tmp and will
refuse any source outside that test sandbox.

The operator must provide the original and candidate SHA256 hashes reported
by persistent_plan_cli. The installer will:
- Revalidate the exact source and candidate hashes and compare the candidate
  against a freshly recomputed removal from the trusted signed-removal ledger.
- Fail if the active source has changed since review, the candidate includes
  even one unrelated change, the server is unapproved, or the backup exists.
- Refuse a SaveConfig=true source and other unsupported/malformed configs.
- In dry-run mode (default) make **no backup and no config changes**.
- With explicit lab-only --apply and privileged invocation, retain an
  exclusive 0600 backup, fsync it, write a private temporary file, replace the
  sandbox source atomically, fsync the config directory and verify SHA256.
- **Never** call wg/awg/wg-quick, restart systemd or modify active tunnel state.

Example on an *isolated copied config*:

    python3 -m wnt_agent.persistent_install_cli \
      --sandbox-root /tmp/wnt-local-lab \
      --policy /tmp/wnt-local-lab/policy.json \
      --server-id SERVER_UUID \
      --state-db /tmp/wnt-local-lab/state/removals.sqlite \
      --config /tmp/wnt-local-lab/config/awg0.conf \
      --candidate /tmp/wnt-local-lab/candidates/awg0-reviewed.conf \
      --backup /tmp/wnt-local-lab/backups/awg0-original.conf \
      --original-sha256 ORIGINAL_CHECKSUM \
      --candidate-sha256 REVIEWED_CHECKSUM

To replace **only the local test copy**, append:

    --apply --i-understand-lab-only

The operation preserves sensitive interface keys in both the candidate and
backup; never publish them. The file-swap lock only coordinates WNT installer
instances, not unrelated privileged config management tools. The backup must
be protected, tested and preserved for operator-led recovery.

**Not durable VPN revocation:** no real VPS has been touched, the live
interface is not changed, service restart ordering is untested, external
config managers may still restore removed peers and SaveConfig behavior
must be validated for each real VPS platform. Do not copy the CLI into a
production startup service or use it against real /etc configs.


## Interrupted lab install: recovery assessment

After an interrupted installation with a retained private backup, run
`python3 -m wnt_agent.persistent_recovery_cli` with the same
`--sandbox-root`, `--policy`, `--server-id`, `--state-db`,
`--config`, `--backup`, `--original-sha256`, and
`--candidate-sha256` arguments used for installation (omit
`--candidate`, `--apply`, and `--i-understand-lab-only`).

Quiesce all config writers before inspection. The tool checks the original
backup against its reviewed SHA256, reconstructs the candidate from the
current signed-removal ledger, and classifies the active file:

- `original_present_review_required`: original bytes remain; review the
  failed operation and live state before deciding how to proceed.
- `candidate_present_durability_unverified`: candidate bytes are present;
  this does not establish a successful fsync or live revocation.
- `unexpected_config_manual_review`: neither reviewed version matches;
  stop and investigate without overwriting the active file.

A missing or unsafe file, changed ledger or incorrect checksum rejects the
assessment. The tool never restores the old config, modifies VPN config
files, re-adds revoked peers, or starts/reloads a service. Automatic rollback
would risk reinstating revoked credentials and is deliberately excluded.
This is a local lab diagnostic, not a production recovery procedure.


## WireGuard kernel recreation lab

A separate GitHub-hosted CI job exercises real Linux WireGuard peer state
in a new, empty network namespace. The normal unprivileged unit test suite
skips this opt-in test. On a disposable Linux host with Python dependencies,
WireGuard kernel support, wireguard-tools and iproute2 installed:

    python_bin="$(command -v python)"
    sudo -n unshare --net -- env WNT_KERNEL_LAB=1 "$python_bin" -m pytest -q -p no:cacheprovider tests/test_wireguard_kernel_lab.py

Run from server-agent. The test refuses to run as non-root, in PID 1's
network namespace, or in a namespace containing any interface except lo.
It creates a down, unaddressed interface with ephemeral keys and no endpoints.
It verifies signed removal, deliberately recreates the old peer set from
the stale test file, checks dry-run and applied reconciliation, installs a
reviewed candidate into the private temporary directory and recreates the
interface twice from that candidate. An unrelated peer must remain present.

A successful run proves only this WireGuard kernel recreation scenario using
wg setconf. It does NOT prove wg-quick/awg-quick or systemd restart ordering,
AmneziaWG compatibility, live traffic behavior, crash durability, or safe
deployment to real VPS nodes. No production config or service is touched.
Missing kernel capability must fail the dedicated job, not silently pass.


### Optional AmneziaWG kernel lab

The same test now has an independent AmneziaWG parameter set using
`/usr/bin/awg`, link kind `amneziawg` and fixed integer Jc/Jmin/Jmax
parameters. It checks that these interface settings remain byte-identical
in the installed candidate, in addition to the signed-removal and
interface recreation assertions. Run only on a disposable Linux host
with a locally installed, reviewed, mutually compatible AmneziaWG kernel
module and userspace tools:

    python_bin="$(command -v python)"
    sudo -n unshare --net -- env WNT_AWG_KERNEL_LAB=1 "$python_bin" -m pytest -q -p no:cacheprovider tests/test_wireguard_kernel_lab.py -k amneziawg

The namespace isolation checks and private temporary-file permissions
are unchanged. The ordinary CI job does not install third-party kernel
modules and does not enable this case. An explicitly enabled AWG test
must fail if its tool or kernel support is unavailable; a skipped AWG
case is not evidence of compatibility. This covers a narrow kernel
configuration, not userspace amneziawg-go, newer protocol parameter
sets, real packet traffic, awg-quick or production restart orchestration.

Upstream references:
- https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
- https://github.com/amnezia-vpn/amneziawg-tools


## WireGuard packet traffic and signed revocation lab

A dedicated CI step runs a second opt-in real kernel test in an empty
network namespace. It creates a second anonymous namespace pinned by a
child process, connects the two with a private veth pair, and configures
two WireGuard interfaces with freshly generated disposable keys and
documentation-range IPv4 addresses. Neither namespace has an Internet
uplink or default route.

The test requires successful ICMP traffic in both directions, nonzero
handshake timestamps and transfer counters. It then verifies and applies
a signed removal via the real agent, checks that the peer is absent,
confirms the underlying link remains reachable, and requires tunnel
traffic to fail in both directions while the tunnel routes remain.

On a disposable Linux host with the dependencies and kernel support:

    python_bin="$(command -v python)"
    sudo -n unshare --net -- env WNT_TRAFFIC_LAB=1 "$python_bin" -m pytest -q -p no:cacheprovider tests/test_wireguard_traffic_lab.py

Run from server-agent. This tests live IPv4 traffic and revocation on
Linux only. It does not test Windows, Android, DNS, IPv6 leakage,
production Kill Switch, persistent configuration reloads or external
connectivity. No production host, route, key or service is used.


## Signed addition in the disposable traffic lab

The fixed-topology kernel traffic test now starts with an empty server
peer list. It verifies a test Ed25519-signed addition bound to the lab
server, intent, revision 1, public key, fixed documentation-range
address and short expiry. Dry run must leave the peer list empty.
Explicit lab execution adds only that one peer; the client initiates
the handshake, and the test checks real bidirectional traffic.
A signed removal at revision 2 must stop traffic, and replaying the
original addition with the existing removal ledger must be rejected.

This is not a general-purpose provisioning agent. The addition helper
requires an explicitly opted-in, isolated network namespace with the
fixed lab interface names, no default route, no existing peers, and a
trusted, serialized lab caller. No arbitrary routes, remote transport,
persistent installation, production signing key, controller issuance
endpoint, or client configuration is enabled. The absence of a local
ledger is not a production anti-replay guarantee. Production provisioning
requires authenticated allocation, transactional state, durable replay
protection, and verification of the applied peer before configuration
issuance.

### Signed lab observation

After the fixed lab addition, the agent can read the actual peer AllowedIPs,
server public key and listen port and sign a short-lived observation using a
separate ephemeral node identity. The receipt is bound to the exact signed
job bytes by SHA-256. No caller-supplied result, private interface key or
traffic contents are included. Observation before addition or after removal
is rejected. The kernel traffic test verifies the signature and actual keys.
This observation is not proof of traffic, persistence or continued availability.


### Controller-to-kernel end-to-end laboratory

The required isolated traffic CI test now creates a disposable SQLite
controller via its actual FastAPI routes (in-process TestClient), with
an MFA administrator, regular user, grant, device and registered
WireGuard public key. The controller signs the real registration.
The agent adds the peer and signs the observed kernel state using a
separate pinned node key. The controller verifies both documents and
returns fixed public laboratory parameters. The client kernel interface
consumes those parameters and its locally generated private key, then
the test checks actual bidirectional traffic. Revoking the grant must
deny fresh parameter issuance, and a test-signed removal matching the
controller's new revision must terminate the tunnel traffic.

Only documentation-range IPv4 addresses in two isolated namespaces
are used. There is no default route, DNS, production configuration,
HTTP delivery endpoint, automatic job dispatch, or Windows/Android
tunnel execution. TestClient exercises real API handlers, not a TLS
network connection. Removal signing is still performed by the lab
harness. All operations remain serialized and disposable.
