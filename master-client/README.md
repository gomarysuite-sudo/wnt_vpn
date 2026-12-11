# WNT VPN Master — development console

First Windows-compatible administration client, using Python 3.12 and
the standard library. No installer or VPN engine yet.

From master-client, connect to a separately started local development
Control Server with an enrolled administrator (see control-server/README.md):

    python -m wnt_master --origin http://127.0.0.1:8000 --allow-local-http

Use a trusted HTTPS origin without the local HTTP flag when testing TLS.
Do not expose the development Control Server publicly. HTTP is allowed
only for explicitly approved literal loopback addresses. The client
does not follow redirects, use environment proxies or disable TLS verification.

Enter username, password and six-digit MFA code interactively. Credentials
are not command-line arguments; the bearer token is held in memory only.
Browse paginated regular accounts and their devices, then type the exact
device UUID to confirm a revocation. Exit with q. Logout attempts to revoke
the server session and always discards the local token. An uncertain
network result requires refreshing the device inventory, not blind retries.

The API's pending_agent and not_applicable statuses are shown literally.
Neither is proof that a live VPN tunnel has been terminated or that
revocation survives restart. Device revocation is irreversible here.

Run python -m unittest discover -s tests -v from master-client.
CI covers the HTTP contract against a local test fixture on Windows
and Linux. Real Control Server integration, expanded user/server management,
production TLS deployment, installers and end-to-end VPN enforcement
remain future milestones.


## Desktop interface

The initial Tkinter desktop UI uses the WHY NOT TEAM dark/orange palette.
From master-client, launch it with Python 3.12 including Tk:

    python -m wnt_master.gui --origin http://127.0.0.1:8000 --allow-local-http

Use only a trusted local development controller for this HTTP example.
The same MasterApi implementation handles authentication and requests.
Network calls run on a worker thread; mutation controls are disabled while
a request is active. The dashboard lists users and devices with pagination,
explicit confirmation before device revocation, and session sign-out.
It shows the controller's pending-agent status, not a tunnel-disconnect claim.
Closing attempts logout after pending requests finish.

CI runs GUI smoke tests using a simulated API on Windows and a Linux virtual
display, in addition to the existing HTTP contract tests. These tests are not
evidence of real controller integration or production VPN functionality.
No installer, VPN engine, production logo asset or full administration suite
is included in this milestone.


## Server catalog administration

After signing in, select Servers to browse paginated catalog records.
Register a catalog entry with its name, region, IP/DNS endpoint, port,
and supported protocol. Registration and enable/disable operations
require explicit confirmation. No SSH, VPS credentials, or privileged
network commands are involved.

Disabling a server changes catalog authorization and requests peer removal
in the Control Server. It does not confirm live tunnel termination or
server shutdown. Enabling a server does not automatically restore revoked
peer access. The status column indicates catalog state, not availability.
On request failure refresh the inventory before deciding whether to retry
an operation; registration is not automatically retried.

API contract tests and graphical smoke tests use local test fixtures.
A real controller and VPN node end-to-end test remains a separate gate.


## Per-user server access

In Users, select a regular account and open Server access. The paginated
table distinguishes server catalog enabled state from the selected account's
grant. Grant/revoke requires confirmation naming both UUIDs and refreshes
the inventory after the controller acknowledgment. Failed requests clear the
visible rows; refresh before retrying. Grants are authorization records, not
evidence of provisioned keys, active tunnels or completed VPN revocation.
This feature requires the matching updated Control Server API.


## Account administration

The Users screen supports creation of regular accounts with a confirmed
password (12–256 characters) and confirmed enable/disable operations.
The client clears both password entry fields before submitting or on
validation failure. Account creation grants no VPN server access by
default. Disabling an account revokes its API sessions and queues peer
removals on the controller; it does not prove that a live VPN tunnel has
terminated. Re-enabling does not restore previously removed peers.
Refresh inventory before retrying uncertain requests.


## Diagnostic report administration

The Reports screen lists consent-based reports from the controller with
pagination and filters for new, investigating, and resolved. Selecting a
report displays its identifiers, versions, network classification and
allowlisted event codes with elapsed times. The client reconstructs the
displayed fields and does not render arbitrary raw logs, configurations,
or unknown response fields. Status changes require confirmation and
refresh the filtered list; a resolved status is a support workflow state,
not evidence of a repaired VPN connection.

This screen does not collect or upload diagnostics, export them to files,
or perform remote commands. Report generation and explicit preview/consent
remain User-client integration tasks. Real controller and node tests are
still required before a release.


## Peer removal monitor

Revocations lists current removal intents from the controller, with
device/server identifiers, revision, and either pending agent or live
absence observed. Observation details show the user, intent, result and
UTC observation/import times. Refresh fetches a new page. This is a
read-only view, not a live health probe, and no public key or raw receipt
is displayed. An imported observation is historical evidence only.


## Controller integration gate

The controller test suite includes a loopback Uvicorn test with the real
MasterApi, a disposable database (SQLite or CI PostgreSQL), MFA, account
creation, catalog grants, device enrollment, diagnostic status, removal
intent, pinned signed agent observation, account disable and logout.
The agent command runner is simulated; no kernel interface or remote VPS
is changed. The test checks the HTTP API contract, not GUI appearance, TLS
deployment, VPN data traffic, DNS, IPv6 or permanent revocation.

Run from control-server after installing requirements-dev.txt:

    PYTHONPATH=../server-agent python -m pytest -q -k master_real_controller_workflow

The Control Server CI path filters include Master and server-agent changes.


## Automatic deployment: SSH preflight

Install the optional Master SSH dependency with
`python -m pip install -r requirements-ssh.txt`. From the authenticated
Servers screen choose Automatic deployment: SSH preflight. Enter an
explicit IP, SSH login/password, port (22 by default) and independently
verified SSH host key SHA256 fingerprint. The Master rechecks its admin
session and opens direct SSH; the password is not sent until the host
key matches. A single fixed read-only command checks OS, architecture,
root/noninteractive sudo, apt availability and Docker CLI presence.
Credentials are not submitted to the controller or persisted. The
password is cleared from the dialog after entry; memory erasure is
not guaranteed. No catalog entry or installed container results.
CI exercises encrypted loopback SSH against a fixture on Windows
and Linux. Real package/container installation is the next gated
milestone described in ../docs/server-provisioning.md.
