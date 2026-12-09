# WNT signed live-interface removal receipts

**Development / offline-only. No production deployment.**

This protocol is the next stage after:
1. Control Server's desired removal row (\`peer_intents.desired_action=remove\`);
2. Controller's offline Ed25519-signed job exporter;
3. VPS agent's local-only verify + live \`awg/wg set ... peer ... remove\`.

The agent can now **optionally** sign its live-interface observation with a *different, agent-owned* Ed25519 private key. The controller can **manually** verify that receipt using the public key pinned for the expected VPS and record it against the current intent revision. This does **not** close the automatic-dispatch or durable-revocation gap.

## Workflow for isolated testing

1. Operator creates **two independent signing keys**. Controller job signer private key stays off VPN nodes; each VPS has a different receipt signing private key. Pin the controller public key on the agent and pin the corresponding VPS public key on the controller. No secret keys are checked in.
2. Operator exports the short-lived removal job from Control Server using \`wnt_control.agent_export_cli\`. Transfer via an authenticated test-only mechanism.
3. On the VPS test host, run the agent command with \`--apply --receipt-key /secure/agent-private.pem --receipt-output /secure/out/receipt.json\` in addition to the required existing \`--policy\`, \`--trusted-public-key\`, \`--job\`, and \`--state-db\` flags.
4. The agent verifies the job and applies the removal to its *currently running* VPN interface. It checks the peer's absence before signing. It refuses to sign a dry run or unsuccessful operation. Output file directory must already exist and be owner-only; the receipt file is created mode 0600 and never overwritten.
5. On the trusted controller operator host, set WNT_DATABASE_URL and pin each VPS public key once:

       python -m wnt_control.node_identity_cli \
         --server-id <EXPECTED_VPS_UUID> \
         --trusted-node-key /secure/pinned/vps-public.pem

   The key must be pinned in an owner-only file and must match the intended VPS.
   The same Ed25519 public key cannot be enrolled for another VPS, and silent
   key replacement is rejected.
6. Transfer the receipt through an authenticated test-only mechanism and import:

       python -m wnt_control.agent_receipt_cli \
         --receipt /secure/incoming/receipt.json \
         --server-id <EXPECTED_VPS_UUID>

7. Control Server loads the enrolled VPS verification key from the database,
   checks the signature, exact server identity, intent revision, public peer key,
   current removal state and expiry, then stores a live-only observation.
   MFA administrators may view read-only records at /v1/admin/peer-receipts and
   enrolled node fingerprints at /v1/admin/node-identities.

The controller never receives or processes agent private keys. Key pinning must be performed through the operator's trusted configuration, not from the untrusted signed receipt. A receipt can be imported only once for a given intent revision.

## Signed payload

Receipt envelope has exactly two fields: \`payload\` and \`signature\`. Canonical signing bytes are JSON of the payload with ASCII escaping, sorted keys and no spaces (\`separators=(',', ':')\`). Payload fields:

- \`version\`: integer \`1\`
- \`kind\`: exact string \`live_peer_removal_receipt\`
- \`intent_id\`, \`server_id\`: canonical UUIDs
- \`revision\`: positive integer
- \`public_key\`: canonical base64-encoded 32-byte WireGuard peer public key
- \`status\`: \`removed_from_live_interface\` or \`already_absent_from_live_interface\`
- \`observed_at\`: integer Unix seconds at the agent's live-state check
- \`expires_at\`: \`observed_at + 300\` (maximum five minutes)

Signature is base64 Ed25519 over canonical payload bytes. Importer rejects duplicate JSON keys, extra/missing fields, invalid types, tampering, an unexpected node, timestamp outside the five-minute window, stale intent revision, replay or already-imported receipt.

## Crucial release blockers

- The cryptographic receipt authenticates **what an agent claims to have seen**. It is not proof that the VPS kernel or a compromised agent is honest.
- A peer can return after VPN restart when present in durable interface configuration. Controller \`peer_intents\` remains \`remove\`, and imported receipt status is **\`live_removal_observed_only\`**, never \`revoked\`.
- There is **no mTLS delivery, automatic job polling, remote receipt upload, certificate rotation, node authorization service, durable peer config reconciliation, or real-VPS testing**.
- An offline operator must enroll and review each VPS UUID and Ed25519 verification key once. Production must automate trusted identity enrollment and rotation.
- Run end-to-end tests on disposable VPS servers with actual \`awg\` and \`wg\` implementations before permitting live revocation. Test kernel state, reboot, interface restart, config restore, concurrent requests and key rollover.
