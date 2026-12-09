# WNT VPN Master — development console

First Windows-compatible administration client, using Python 3.12 and
the standard library. No installer, desktop GUI or VPN engine yet.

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
and Linux. Real Control Server integration, GUI, user/server management,
production TLS deployment, installers and end-to-end VPN enforcement
remain future milestones.
