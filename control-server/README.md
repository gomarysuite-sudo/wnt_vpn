# WNT Control Server 0.2 — development only

This first vertical slice implements real HTTP authentication, database persistence, administrator-only account/server management, explicit server catalog grants, device IDs, and consent-based structured diagnostic tickets. It is not a VPN gateway and does not issue tunnel keys, provision VPS, enforce tunnel revocation, accept raw logs or install compatibility profiles. An API grant is not VPN authorization; revocation here removes API access only.

## Local development (Python 3.12+)

```bash
cd control-server
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export WNT_DATABASE_URL=sqlite:///./wnt-dev.db
python -m wnt_control.cli init-db
python -m wnt_control.cli bootstrap-admin master
export WNT_RATE_LIMIT_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
uvicorn wnt_control.app:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers
```

On Windows use PowerShell .venv\Scripts\Activate.ps1 and set $env:WNT_DATABASE_URL. Password is entered interactively, never committed. For PostgreSQL use a dedicated database and a postgresql+psycopg:// DSN supplied in the environment. The create_all schema is development-only; never use test fixtures against a real database.

Run `python -m pytest -q`. CI tests SQLite and a disposable PostgreSQL service. The CLI purge-expired command removes expired sessions and reports older than 30 days; scheduling it is deployment work.

## API

- POST /v1/auth/login: username/password, one-hour bearer token (hash stored, no refresh yet).
- GET /v1/auth/me; POST /v1/auth/logout.
- POST/GET /v1/admin/users; PATCH /v1/admin/users/{id}: create regular user, list, enable/disable (disabling revokes API sessions).
- POST/GET /v1/admin/servers; PATCH /v1/admin/servers/{id}: register catalog metadata, list, enable/disable.
- PUT/DELETE /v1/admin/users/{id}/servers/{id}: grant/revoke server visibility.
- GET /v1/servers: only enabled servers with an explicit grant.
- POST /v1/devices: register a user-owned random device ID.
- POST/GET /v1/diagnostics: consent and own device required; structured event codes only, own reports only.
- GET /v1/admin/diagnostics; PATCH /v1/admin/diagnostics/{id}: list/filter and update report status.

## Production gates

No public deployment yet. Require TLS, MFA and brute-force/rate limits, request-size and quota limits, credential/session lifecycle and device revocation, reviewed migrations and backup/restore, scheduled retention, security review, agent mTLS, actual per-device tunnel key enrollment/revocation, diagnostics preview and client redaction. Administrator bootstrap must be an exclusive offline operation. No SSH secrets, arbitrary remote execution or client traffic collection are implemented. Logs/tokens must not be added to reverse-proxy access logs. Do not equate catalogue permission with tunnel access.


## Request and abuse limits

- All HTTP bodies are limited to 32 KiB of actual received bytes, including chunked requests. Encoded bodies are rejected; malformed or duplicate Content-Length is rejected.
- Validated login attempts: 120/minute globally, 20/minute per source (IPv6 /64), 8/minute per normalized username. Unknown accounts follow the same rules. Limits count successful and unsuccessful attempts; all rules run before password hashing.
- Device registration: 10/day per account. Diagnostic submission: 20/hour per account. These are attempt quotas, not lifetime device limits.
- Shared SQLite/PostgreSQL fixed-window counters use atomic conditional upserts, persisted across workers/restarts with the same database/key. Counter keys are HMACs rather than raw IPs or usernames. Quota errors return 429 and Retry-After; storage failure returns 503 without proceeding.
- Windows are aligned to Unix time. Bursts at window boundaries, shared NAT, deliberate account/global quota exhaustion and slow or numerous connections remain risks. This is a conservative development default, not a DDoS defense. Use a properly configured trusted reverse proxy with request timeout, concurrency, header size and distributed ingress limits; never trust arbitrary forwarded headers. The application uses ASGI client identity, not X-Forwarded-For directly. Expired buckets require scheduled purge. No public deployment yet.
- Set WNT_RATE_LIMIT_KEY to a secret random 32-byte value encoded as 64 hex digits. Preserve and share it across application restarts/workers, never commit it. The example command generates the value at first setup, not on every restart. Existing development databases need init-db again to add the rate_buckets table; reviewed migrations are still required for production.

## Database migrations (new databases only)

Use Alembic for **new, empty databases**: `cd control-server && WNT_DATABASE_URL=... alembic upgrade head`.
The baseline revision creates the complete current schema, including rate-limit counters. Run `alembic current` to inspect revision.
The baseline is **not** an in-place migration of existing databases. For any database previously created by `init-db`, take a verified backup and have an operator compare the live schema to the baseline before considering `alembic stamp 0001_baseline`; never stamp a mismatching schema. Never run `downgrade base` against any database with real data. The old `init-db` command remains for local development only and must not be used for production provisioning. Test migrations run against a fresh isolated SQLite database.


## Mandatory administrator TOTP (0.3 development milestone)

Set WNT_MFA_ENCRYPTION_KEY to a persistent Fernet key. Generate it once using Python cryptography. Back it up in a secure secret manager and never commit the key or a TOTP seed. The key must be shared by all worker instances and stable across restarts.

Run Alembic upgrade head for a new database; for an existing database, take a verified backup and review migration 0002_admin_mfa. Create an administrator with the existing bootstrap-admin command. Then use the local trusted terminal command: python -m wnt_control.cli enroll-admin-mfa master. Offline enrollment verifies the administrator password and an authenticator's six-digit TOTP. The terminal prints the secret once; no API endpoint exposes it. Restrict terminal access and scrollback.

Administrator API login fails closed until enrollment; existing API sessions are revoked when enrolling. Admin login thereafter requires totp_code in JSON. Previously accepted 30-second steps are never reaccepted even across workers. Clock drift tolerance is plus/minus one step. TOTP is not phishing-resistant MFA. No public deployment until TLS, recovery workflow, audit review, secure secret rotation, and penetration tests are complete.

## Device metadata revocation

Authenticated users can list their registered device IDs via GET /v1/devices.
Administrators using MFA can list devices of a named user using
GET /v1/admin/users/{user_id}/devices and disable a device with
POST /v1/admin/users/{user_id}/devices/{device_id}/revoke.
Revoked device IDs cannot submit diagnostics. This is intentionally a one-way
administrative action, with audit entry on first revocation.

**Limitations:** tokens are account-scoped, not device-bound. This endpoint
does not revoke the user's API token, disable an existing tunnel, remove an
AmneziaWG peer, or push a change to any server. End-to-end revocation requires
per-device credentials and the authenticated VPN server agent.

## Per-device WireGuard peer *intent* (0.4 development milestone)

An authenticated account can submit its own device's public X25519 key for a granted,
enabled WireGuard/AmneziaWG server using POST /v1/devices/{device_id}/peers/{server_id}
with JSON {"public_key": "<44-character base64 WireGuard public key>"}.
The endpoint validates canonical 32-byte encoding, the device ownership and grant;
only one immutable key per device/server is accepted, and the same public key
cannot be registered in multiple intents. A request returns HTTP 202 and records
desired_action=add. No private key or tunnel config is issued or stored by the API.

Disabling an account, disabling a server, revoking a grant, or revoking a device
changes affected intents to desired_action=remove and increments their revision.
Admin-only GET /v1/admin/peer-intents shows the durable **desired** operations.
The applied field is currently always false because no node agent exists yet.

**Critical limitation:** these are reconciliation intents, not active server peers.
Registering an intent does not activate VPN service. Revoking an intent does not
remove an active VPN peer or terminate a tunnel. Accounts still use user-scoped
tokens, so this is not cryptographic device authentication or proof of private
key possession. Do not expose this service publicly or promise VPN revocation.
A future signed/mTLS-authorized node agent must reconcile per-node state and
provide durable acknowledgements before any "applied" status can exist.

## Offline per-VPS receipt identity pinning

Use versioned Alembic migration 0005_node_identities. On a trusted operator
host, pre-provision each VPS Ed25519 **public** key in an owner-only PEM file.
Run python -m wnt_control.node_identity_cli --server-id UUID
--trusted-node-key /secure/pinned/vps-public.pem. Keys are stored in the
database per server, with a SHA-256 fingerprint. The same key cannot be
assigned to multiple servers; rotation and overwrite are deliberately blocked.
The receipt importer no longer accepts a per-invocation public key: it loads
the pinned identity for the requested server, rejecting absent/disabled nodes.

The local receipt import command is:
python -m wnt_control.agent_receipt_cli --receipt /secure/incoming/result.json
--server-id UUID

This is **offline-only** and does not implement automatic mTLS agent contact
or real tunnel revocation. No VPS keys or production secrets are bundled.


## Administrator grant inventory

GET /v1/admin/users/{user_id}/servers?limit=50&offset=0 returns the server
catalog with an additional boolean granted field scoped to the requested
regular account. Includes disabled servers so existing grants remain visible
and can be removed. Requires administrator authorization and MFA enrollment,
rejects nonexistent or administrator target accounts, and uses bounded
pagination. Existing PUT/DELETE grant routes are unchanged. No schema
migration or VPN-node change is required.


## Administrator revocation inventory

GET /v1/admin/revocations returns a paginated, administrator-only view
of removal intents. A stored observation is shown only when its intent,
server and revision match the current removal intent and its result is
an accepted live-interface observation. Pending means no matching
observation. No public keys, signatures or receipt contents are returned.
Neither status establishes durable configuration removal, current VPN
traffic state or permanent revocation. No schema migration is required.


## Laboratory signed peer-add issuance

An offline helper, disabled unless explicitly opted in for a disposable
lab, now binds a signed addition envelope to an actual registered
revision-1 peer intent in the controller database. It rechecks the
enabled regular user, owned enabled device, current grant, enabled
WireGuard server and exact fixed laboratory endpoint. Multiple peer
intents on the same laboratory server are rejected because only one
fixed documentation-range tunnel address is supported. It signs using
an ephemeral Ed25519 key provided by the lab caller.

The API tests create actual user, grant, device and peer-intent records,
verify the signed envelope with the server agent's existing verifier,
and check that revocation prevents fresh issuance, even after granting
access again to the revoked intent. Issuance does not mark a peer
as applied or issue a usable client configuration.

No HTTP signing endpoint, automatic dispatch, VPS provisioning,
production key, address allocation pool, or persistent applied-state
receipt is introduced. PostgreSQL intent-row locking is not a complete
transactional allocation or revocation mechanism: the disposable lab
caller must serialize issuance, application and removal. A previously
signed envelope remains valid until expiry unless the agent rejects
it using its local state. Production work requires durable allocation,
anti-replay, signed application observations and authorization checks
at the point of delivering client configuration.

### Verify signed lab addition observation

The offline lab verifier checks the original controller-signed job, the
separate pinned node Ed25519 identity, the exact job SHA-256, strict fields,
short expiry and current account/device/grant/intent authorization. It returns
only a transient observation result including the observed server public key.
The API integration test uses a synthetic signed protocol fixture, not a stored
receipt or a claim that a real peer was applied. Actual kernel observation
is tested separately in server-agent CI. No configuration is issued, no
receipt is persisted, and no existing applied flag is changed. The lab caller
must still serialize operations; replay protection, durable provisioning,
transactional address allocation and end-to-end issuance remain open.
