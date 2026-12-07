# WNT Control Server 0.1 — development only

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
uvicorn wnt_control.app:create_app --factory --host 127.0.0.1 --port 8000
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
