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


## Experimental Windows key custody

The Windows vault uses current-user DPAPI (no plaintext fallback, no
machine-wide scope, no UI) to protect private and public key material.
Records are bound to an independently trusted controller identity,
account, device and server. An existing absolute private directory must
be supplied by the caller. Only ciphertext is written; a complete
record is published with a hard link on a filesystem supporting that
operation, without overwriting an existing record. Recovery validates
the binding and re-derives the public key using the approved wg utility.
On errors, do not regenerate or register a replacement automatically.

Native Windows CI tests the DPAPI round trip, duplicate protection,
wrong binding, damaged records and inconsistent derived public keys
with disposable test material and a mocked derivation adapter.
Linux rejects use of native DPAPI and tests identity validation.

This is not yet a production key manager: directory ownership and ACL
provisioning, trusted controller identity derivation, verified Windows
wg binaries, recovery/rotation, and engine integration remain pending.
DPAPI cannot defend against malware running as the same Windows user;
Python does not guarantee erasure of immutable byte copies. Do not
store production credentials or enable peer registration using this
experimental vault. No server, tunnel or GUI changes are included.


## Experimental two-step key enrollment

PeerEnrollment separates explicit local key preparation from a second,
explicitly confirmed registration of an already stored key. Both operations
recheck account, authorized Windows device and compatible server. The
local vault must round-trip the protected record and reproduce the public
key. Registration never generates or replaces a key and sends only the
recovered public key; the result remains pending_provisioning. A failed
registration is not retried automatically.

The configured controller origin has a stable scheme/host/effective-port
identity, which must match a caller-approved identity. This is not a
certificate pin or an installation identifier. The operator must trust
the origin and secure the local vault directory and approved utility.
Use the API serially. This coordinator is not exposed in the GUI or CLI;
directory ACL provisioning, reviewed Windows binaries and a real
end-to-end enrollment test remain deployment gates. Unit tests use
mocked API, vault and key adapter. No tunnel is created.


## Experimental private directory gate

On Windows, `KeyVault.open_private(path, create=True)` creates a new
directory under an existing operator-trusted parent using a protected
native DACL. The owner must be the current Windows user; the only allowed
access entries are that user and LocalSystem, with file/container
inheritance. It refuses to modify or silently adopt an existing
directory. To reopen a previously created vault, omit `create=True`.
The private entry point verifies the directory again before inspecting
records and writing or publishing ciphertext. Relative paths, remote
UNC paths, reparse-point ancestors and unexpected ACLs are refused.

Native Windows CI tests directory creation and verification, refusal of
ordinary inherited ACLs, DPAPI round-trip and detection of a replacement
directory. The previous constructor remains an experimental low-level
test interface and does not provide this ACL gate. This is not a
handle-based race-proof filesystem sandbox: a trusted, non-writable
ancestor chain is still required, and record-level ACLs and concurrent
path replacement have not been comprehensively verified. Real Windows
engine installation/provenance, end-to-end enrollment, recovery and
rotation remain open gates. No GUI exposure or tunnel operations.


## User diagnostic preview and consent

The experimental diagnostics module accepts only structured, allowlisted
events from a trusted engine adapter. It validates UUIDs, bounded version
strings, platform-independent network/engine/protocol classifications and
WNT error codes with elapsed times. Unknown fields, free-text logs and
invalid event counts are rejected. No raw keys, configurations, URLs,
tokens, browsing history or arbitrary logs are collected.

Preparation verifies the account and configured controller origin, then
creates an immutable JSON preview and its SHA-256 digest. A separate
submission requires explicit consent, approval of the preview digest and
approval of possible direct (outside-tunnel) controller transport. It
rechecks the identity and validates the payload before sending. The
controller still enforces device ownership and server access. The digest
is a snapshot consistency check, not an authorization credential.
Requests are not automatically retried after failure.

This is a callable development module, not yet a graphical consent flow,
persistent queue or diagnostic collector. The client does not yet detect
tunnel failures or determine actual routing. Tests use synthetic events,
including a real disposable controller round-trip into Master reports.
No production report is sent. A future adapter must derive version fields
from trusted build metadata rather than accept arbitrary user text.


## Windows upstream package verification laboratory

A separate Windows CI job verifies the pinned amd64 WireGuard 1.1.1 MSI.
The verifier uses the upstream Ed25519 public key and signed release-list
format documented in the v1.1.1 updater source. It accepts only the
pinned filename, checks the signed BLAKE2b-256 digest and compound-file
header, refuses redirects, limits response sizes and will not overwrite
an existing output. Windows then checks Authenticode using its normal
trust policy. The temporary package is deleted after the test.

The live signed list is mutable; if the pinned version disappears,
verification fails and requires a reviewed pin update. A signed list
does not by itself establish freshness. No MSI is installed, extracted,
executed, redistributed or published; no driver or service is changed.
A reviewed extraction and real Windows utility test remain separate
milestones. The verifier is not exposed in the user application.

References:
- https://github.com/WireGuard/wireguard-windows/tree/v1.1.1/updater
- https://download.wireguard.com/windows-client/


## Windows native key utility laboratory

The provenance job now attempts a read-only extraction of the exact
wg.exe file from the verified MSI. Windows Installer database metadata
is queried in read-only mode to identify the embedded cabinet member.
The hosted runner's 7-Zip extracts only that cabinet and member; the
MSI is never installed or executed. The extracted executable must
have a valid Authenticode signature and the expected file size.

CI then checks real wg.exe genkey/pubkey using the existing adapter,
cross-checks X25519 public derivation and tests storage and recovery
through the native ACL-protected DPAPI vault. The digest of the extracted
utility is used to detect subsequent replacement in the adapter; it
is not an independent release pin. The upstream signed MSI and
Authenticode checks establish the tested provenance boundary.

Only disposable generated keys and a temporary directory on a hosted
Windows runner are used. No tunnel starts, no driver/service is
installed or modified, and no server enrollment occurs. Extraction
tool compatibility and the actual native utility tests must pass CI
before this milestone is considered verified.


## Actual TCP reachability measurement laboratory

The local latency lab measures real TCP connect time with monotonic time on
Windows and Linux, takes three samples per endpoint and passes them to the
reachability ranking policy. It accepts only literal 127.0.0.1 or ::1,
at most four endpoints, explicit laboratory approval and a laboratory
environment flag. The entire batch is validated before opening any sockets.
Each connect has at most a one-second timeout, and the batch has a
12-second deadline; cancellation discards incomplete results. No application
payload, DNS resolution, VPN credential, route modification or automatic
connection is used.

Tests create a local listener and a reserved non-listening port, verify
real successful and refused connections and confirm that successful TCP
reachability cannot become a verified VPN recommendation. No public nodes
are contacted. Production probing still requires current authenticated
catalog/profile delivery, explicit probe permission and reviewed routing
and kill-switch enforcement. UDP, ICMP and authenticated engine probes
remain separate gates. This is a callable test module, not a GUI feature.
