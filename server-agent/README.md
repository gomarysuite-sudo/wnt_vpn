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
