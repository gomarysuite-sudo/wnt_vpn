# Offline signed removal handoff (development only)

This is a manual interface between Control Server desired-state records and the
local-only agent from PR #7. **No automatic delivery, secure transport, signing
service, or acknowledgements are implemented.** Use only isolated test data.

The signer must run on a trusted host with read access to WNT_DATABASE_URL and
a locally held Ed25519 signing **private** key. The agent holds the pinned
corresponding **public** key. Never send the private key to the VPS.
Only a peer intent with desired_action=remove can be signed.

## Test-only procedure

1. Create a test-only Ed25519 key pair using a trusted local security process,
   with the private PEM owned by the operator and mode 0600. Provide its public
   PEM to the agent through a separate authenticated channel.
2. Ensure the intended peer is marked as a removal in the control database.
3. On the trusted operator host, set WNT_DATABASE_URL and run:

       python -m wnt_control.agent_export_cli --intent-id <UUID>          --signing-key /secure/controller-private.pem          --output /secure/jobs/removal.json --ttl 120

   The output directory must be pre-existing, owned by the current operator and
   mode 0700. The output must not already exist. The command creates a 0600
   job file, and never overwrites an existing file.
4. Manually transfer the signed job over an authenticated channel to a test VPS
   and run the local agent's CLI in its default validate-only mode first.

Expiry is at most 5 minutes. Offline signing alone cannot prevent an authorized
but compromised signer from issuing commands, so protect the signing key.
There is no claim of transport authentication, persistent peer removal,
automatic retries, acknowledgement, or VPN revocation at this stage.

## Security review outstanding

- Dedicated signing service and isolated hardware/secret-store key control.
- Fresh desired-state revalidation at dispatch time.
- Authenticated control-plane to node transport (mTLS), node identity pinning.
- Durable acknowledgement bound to server ID, intent ID and revision.
- Protection against in-flight races and replay after config reload.
- Persistent configuration reconciliation and real VPS test.
- Distinct machine/device credentials, private-key proof, and audit trails.
