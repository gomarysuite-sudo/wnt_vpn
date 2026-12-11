# Xray configuration laboratory

The pinned Amnezia source (83932d654fab005ced49f0b5e75ee6404b15f6a1)
uses Xray v26.10.31 in client/server_scripts/xray/Dockerfile. The lab pins
the upstream Linux amd64 release archive, its exact byte length and SHA-256
from the official GitHub release asset metadata. Upstream source tag
v26.10.31 resolves to a4a3dff5b20c2faae567b742c172c7b95e75c083.
The digest is a reviewed archive identity, not an independent publisher
signature or reproducible-build attestation. Only the expected ELF binary
is extracted; no archive-provided scripts or data files are executed.

CI validates the actual binary version, generates disposable REALITY
X25519 material and checks server/client configurations using Xray run
-test in an unprivileged, isolated Linux network namespace with only
loopback and no default routes. No real VPS or public cover site is
contacted. Server configs have a blackhole outbound; no proxy starts.
Positive cases: RAW/REALITY/Vision, XHTTP/REALITY with empty flow,
gRPC/REALITY with empty flow. Negative cases: WebSocket/REALITY and
legacy security=xtls. These are configuration acceptance tests, not
evidence of a successful protocol handshake or encrypted data path.
The pinned upstream source supports REALITY on RAW, XHTTP and gRPC;
gRPC and WebSocket transport are deprecated in that version. Do not
interpret an accepted configuration as a released deployment profile.

Next gates: actual local REALITY handshake and controlled data exchange,
wrong-identity rejection, reviewed container image and immutable
deployment bundle, installation/rollback, client engine integration,
real traffic and leak tests. No production service or automatic
installer changes are included.

References:
- https://github.com/amnezia-vpn/amnezia-client/blob/83932d654fab005ced49f0b5e75ee6404b15f6a1/client/server_scripts/xray/Dockerfile
- https://github.com/XTLS/Xray-core/releases/tag/v26.10.31
- https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.10.31
- https://github.com/XTLS/Xray-core/blob/a4a3dff5b20c2faae567b742c172c7b95e75c083/infra/conf/transport_internet.go
