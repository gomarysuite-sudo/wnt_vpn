# WNT test-only mTLS staged-job dispatcher

**Not for public deployment. No production authorization or credentials are provisioned.**

The early outbound mTLS fetcher in server-agent now has a matching **loopback-only**
controller-side test dispatcher. It serves a previously signed, short-lived
desired_action=remove command to the **exact enrolled TLS client certificate**,
never generates signing keys, handles a private signing key, issues arbitrary
commands, or acknowledges permanent VPN revocation.

This is a manual signed-job staging workflow, **not an autonomous deployment
system**. Separate transport/authentication hardening, certificate lifecycle,
automatic signing and durable VPN peer-config reconciliation remain blocked.

## Test-only prerequisites

Provision locally, without committing secrets:

1. One dedicated private mTLS CA, a localhost server certificate and a unique
   client certificate for each VPS, all signed by that same private test CA.
2. Enroll each VPS UUID in a **local owner-only** policy JSON:
   {"version":1,"nodes":{"<VPS_UUID>":"<SHA256_OF_CLIENT_CERT_DER_IN_LOWERCASE_HEX>"}}.
   A single client certificate cannot identify more than one VPS.
3. Independently, pin the controller Ed25519 job-signing **public** key locally.
   The controller signing **private** key must remain with the offline signer.
4. Sign only a currently pending peer removal via the existing
   wnt_control.agent_export_cli. Stage the resulting full, canonical signed
   JSON envelope at <STAGE_DIR>/<VPS_UUID>.json with owner-only permissions.
5. The directory containing policy, CA, cert, key and controller public key,
   and the stage directory, must be absolute, owned by the operator and private
   (0700). Each contained file must be regular, owned by that operator,
   and mode 0600. No symlinks.

## Test server command

    python -m wnt_control.staged_dispatch_cli \
      --i-understand-test-only \
      --stage-dir /private/staged \
      --policy /private/controller/tls-node-fingerprints.json \
      --controller-public-key /private/controller/job-signing-pub.pem \
      --ca-cert /private/controller/client-ca.pem \
      --server-cert /private/controller/localhost.pem \
      --server-key /private/controller/localhost-key.pem \
      --port 8443

The service **refuses non-loopback binds** and serves only 127.0.0.1.
A corresponding agent running on the *same host* can fetch via
https://localhost:8443 with its unique mTLS client certificate and the
separately pinned controller public signing key. No public remote access is
supported in this experimental stage.

### HTTP behavior

GET /v1/agent/<VPS_UUID>/next:

- TLS client-certificate handshake is required with the configured private CA.
- The client's certificate DER SHA256 fingerprint must match **that exact UUID**.
- A missing staged job yields HTTP 204, never a request to add a peer.
- A valid signed job is returned with HTTP 200, application/json, no-store.
- Before delivery the dispatcher verifies the Ed25519 signature, short TTL
  (no more than five minutes), remove action, canonical VPS UUID, current
  database peer_intents row and exact revision/public key.
- Unauthorized node / wrong cert gets HTTP 403; unsafe or stale staged state
  gets HTTP 503; no internal exceptions or peer keys are logged.
- No redirects, POST actions or automatic tunnel modifications are implemented.

## Release blockers

- This Python HTTPServer is only a loopback test fixture. It has not been
  audited for public exposure, connection/handshake DoS or production TLS setup.
- A certificate from the same CA is not enough: per-node fingerprints matter.
  The mapping is a **separate operator-provisioned staging policy**, not the
  receipt-signing Ed25519 identity stored in node_identities.
- Automatic command signing, mTLS certificate enrollment/rotation, authenticated
  remote delivery, receipt upload, queue retries, audit, continuous service
  supervision, privilege separation and permanent config changes are missing.
- The agent's mTLS fetch CLI saves the job only. It **does not execute** the
  command; no real VPS or tunnel operation is exercised by this dispatcher.
- A true end-to-end remote MVP needs a security review, real disposable VPS
  tests and controls against reintroducing a removed peer on interface restart.

## Opt-in POST of signed live-operation receipts

A test VPS can now submit a previously generated Ed25519-signed receipt
using mTLS to POST /v1/agent/{SERVER_UUID}/receipts. Unlike GET /next, this
operation records a signed observation in the database, but **never alters
the desired remove operation, confirms durable revocation, or runs a VPN
command**.

At the TLS boundary, the dispatcher first authenticates the client certificate
against the exact VPS UUID and the locally enrolled SHA256 certificate
fingerprint. The request must have exactly one Content-Length header (between
1 and 16384), Content-Type application/json, no transfer encoding or compressed
content. Every receipt must independently verify against the Ed25519 PUBLIC
receipt key registered under the same VPS UUID in the Control Server database.
Expired, stale, unsigned, mismatched and repeated receipts are rejected. Only
a successful import returns HTTP 201 and a minimal acknowledgment with status
live_removal_observed_only. No peer key or raw receipt is echoed.

To test manually, securely enroll the VPS receipt signing public key using
wnt_control.node_identity_cli on the controller, and run from the agent:

    python3 -m wnt_agent.upload_cli \
      --controller https://localhost:8443 \
      --server-id SERVER_UUID \
      --ca-cert /private/ca.pem \
      --client-cert /private/node.pem \
      --client-key /private/node-key.pem \
      --receipt /private/agent-signed-result.json

This remains **loopback-only**. Uploads are manual, not a background workflow,
and real VPS connectivity, protection against forged/compromised operators,
certificate/key rotation and persistent server config reconciliation are not
yet implemented or tested.
