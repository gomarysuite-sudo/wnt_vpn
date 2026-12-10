# WNT VPN User — development foundation

Separate regular-account client, with no administrator API or SSH operations.
Requires Python 3.12. Run on a test Windows system:

    python -m wnt_user --origin https://controller.example.org

Run from the user-client directory. HTTP is refused except explicitly enabled
literal loopback test origins (--allow-local-http). TLS certificates are verified.
Session tokens stay in process memory; no configuration or credential file is
created. Device enrollment is opt-in and not automatically repeated after failure.
The catalog represents authorized enabled servers, not connectivity or provisioned
VPN credentials. The console is a development tool, not a tunnel client; Android,
local key management, VPN engine integration, diagnostics and installer remain
future stages.
