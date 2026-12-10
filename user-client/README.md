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


## Desktop development interface

From user-client run:

    python -m wnt_user.gui --origin https://controller.example.org

The Tk desktop displays only authorized server and device records, with
pagination, explicit Windows device enrollment and sign-out. It uses a
serialized worker for API calls, clears the password input before sending
login, and discards displayed inventory after a failed request. Linux
graphical testing is supported but Windows enrollment is disabled there.
The interface permanently labels VPN as unavailable until a tunnel engine
is integrated. No connection button, key storage, installer or Android
client is included in this stage. GUI CI uses simulated API responses;
the separate controller CI exercises real loopback HTTP.


## Public peer registration contract

The User API now supports explicitly confirmed WireGuard/AmneziaWG peer
registration requests using canonical 32-byte public keys supplied by a
future reviewed engine adapter. The caller must pass the public key only;
never pass a private key, configuration, or arbitrary file. Base64
validation alone cannot distinguish public and private X25519 bytes, so
this method is not exposed as a paste-key GUI or CLI. The response is
strictly verified and returned as pending_provisioning, not as a working
VPN configuration. The controller still enforces account, device and
server authorization. No automatic retry or local key generation is
implemented here. Tests exercise authorized requests, idempotency,
conflicts, denied servers and removal intent after grant revocation.


## WireGuard key utility laboratory

The key adapter invokes only upstream `wg genkey` and `wg pubkey`
(see https://www.wireguard.com/quickstart/#key-generation). The private
key is passed through stdin, not command-line arguments, logs, or files.
The adapter accepts an absolute operator-approved executable and its
independently verified SHA-256, rechecked before each invocation.
Trust the installation and protect the executable and its parent
directory: hashing alone does not establish provenance or prevent races.

Linux CI installs wireguard-tools from the runner's distribution and
compares its public key derivation with the cryptography X25519 library.
Windows CI covers mocked process invocations and validation only.
This is a disposable key-generation test, not a tunnel implementation.
The key pair is ephemeral; dropping a Python reference does not guarantee
memory erasure. No registration is performed, because persistent local
key custody and recovery have not been implemented. Do not use this
laboratory adapter with production credentials or deploy it to users.
