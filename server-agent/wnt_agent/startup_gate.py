"""Read-only pre-start checks for already-revoked WG/AWG peers.

A TEST/LAB safety gate for local config snapshots. It never starts a VPN
service, guarantees continuous enforcement, or validates actual kernel peers.
A production startup dependency needs OS-specific ordering and real VPS tests.
"""
import hashlib

from .persistent_install import SHA256
from .persistent_plan import (
    DIRECTIVE, HEADING, PlanError, _check_server, _private_file,
    _read_private_config, confirmed_removals, render_removed_peers,
)


class StartupGateError(PlanError):
    """Generic gate failure that does not contain VPN private material."""


# Explicitly reject wg-quick/awg-quick shell hooks and unrecognized directives.
# The list is intentionally narrow. Operators must audit any newer upstream
# extensions before deciding if they are safe for this gate.
INTERFACE_OPTIONS = frozenset({
    "privatekey", "listenport", "fwmark", "address", "dns", "mtu",
    "table", "saveconfig", "jc", "jmin", "jmax", "s1", "s2",
    "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
})
PEER_OPTIONS = frozenset({
    "publickey", "presharedkey", "allowedips", "endpoint",
    "persistentkeepalive",
})


def _reject_restart_hooks(contents):
    """Conservatively reject executable hooks and unsupported directives."""
    section = None
    private_key_fields = 0
    for line in contents.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        heading = HEADING.fullmatch(line)
        if heading:
            section = heading.group(1)
            continue
        directive = DIRECTIVE.fullmatch(line)
        if directive is None or section not in ("Interface", "Peer"):
            # render_removed_peers separately enforces structural validity.
            raise StartupGateError("Unsupported startup configuration directive")
        field = directive.group(1).lower()
        options = INTERFACE_OPTIONS if section == "Interface" else PEER_OPTIONS
        if field not in options:
            raise StartupGateError("Executable hook or unsupported directive forbidden")
        if section == "Interface" and field == "privatekey":
            private_key_fields += 1
    if private_key_fields != 1:
        raise StartupGateError("Expected exactly one private interface key field")


def check_prestart_snapshot(state_db, local_policy, server_id, config_path,
                            expected_sha256):
    """Reject start if the persistent file still contains a signed-removed peer.

    A required SHA256 binds the check to a reviewed config revision. The
    verified owner-only ledger must contain at least one applied signed
    removal for this VPS; empty or damaged ledgers fail closed. No files are
    created and no wg/awg command is invoked.
    """
    interface = _check_server(server_id, local_policy)
    if (not isinstance(expected_sha256, str) or
            not SHA256.fullmatch(expected_sha256)):
        raise StartupGateError("Reviewed persistent-config checksum required")
    trusted_path = _private_file(
        config_path, expected_name=interface.interface + ".conf")
    removals = confirmed_removals(state_db, local_policy, server_id)
    contents = _read_private_config(trusted_path)
    digest = hashlib.sha256(contents).hexdigest()
    if digest != expected_sha256:
        raise StartupGateError("Config changed after operator review")
    # First parse all sections and refuse SaveConfig that could restore peers.
    # This parser is deliberately strict about duplicate/missing PublicKey.
    _, stale_peer_sections = render_removed_peers(contents, removals)
    if stale_peer_sections:
        raise StartupGateError("Revoked peer still present in startup config")
    _reject_restart_hooks(contents)
    return {
        "status": "local_snapshot_clean_no_start_performed",
        "server_id": server_id,
        "interface": interface.interface,
        "config_sha256": digest,
        "locally_revoked_keys_checked": len(removals),
        "stale_peer_sections": 0,
        "vpn_started": False,
    }
