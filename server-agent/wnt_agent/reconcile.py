"""Re-check previously signed removals after tunnel restart/config reload.

This is local-only, manually invoked, and not a continuous prevention policy.
No network, no tunnel config rewriting, no peer addition.
"""
import base64
import binascii
import sqlite3
import subprocess
from uuid import UUID

from .core import AgentError, LocalInterface, _peer_is_present, _run, INTERFACE_RE, ALLOWED_TOOLS
from .state import secure_state_db, StateError


def _validate_row(intent_id, server_id, peer, revision):
    try:
        if str(UUID(intent_id)) != intent_id or str(UUID(server_id)) != server_id:
            raise ValueError()
        if type(revision) is not int or revision < 1:
            raise ValueError()
        if not isinstance(peer, str) or not peer.isascii():
            raise ValueError()
        key = base64.b64decode(peer, validate=True)
        if (len(key) != 32 or not any(key) or
                base64.b64encode(key).decode("ascii") != peer):
            raise ValueError()
    except (ValueError, TypeError, binascii.Error, AttributeError):
        raise AgentError("Corrupt signed-removal state") from None


def reconcile_local_removals(state_db, local_policy, *, execute=False,
                             runner=subprocess.run, max_rows=1000):
    """Re-remove keys that were restored to the live interface since last check."""
    if type(max_rows) is not int or not (1 <= max_rows <= 1000):
        raise AgentError("Invalid reconciliation bound")
    try:
        path = secure_state_db(state_db, create=False)
    except StateError:
        raise AgentError("Insecure or absent local removal state") from None

    try:
        with sqlite3.connect(str(path), timeout=15) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT intent_id, server_id, public_key, revision FROM applied_removals "
                "ORDER BY intent_id LIMIT ?", (max_rows + 1,)
            ).fetchall()
            if len(rows) > max_rows:
                raise AgentError("Too many local removals for one reconciliation")
            # Validate the ENTIRE batch before any privileged changes.
            for intent_id, server_id, key, revision in rows:
                _validate_row(intent_id, server_id, key, revision)
                interface = local_policy.get(server_id)
                if (not isinstance(interface, LocalInterface) or
                        interface.tool not in ALLOWED_TOOLS or
                        not INTERFACE_RE.fullmatch(interface.interface)):
                    raise AgentError("Removed server is not in local allowlist")
            counts = {"checked": 0, "already_absent": 0, "would_remove": 0, "removed": 0}
            for intent_id, server_id, key, _ in rows:
                interface = local_policy[server_id]
                counts["checked"] += 1
                present = _peer_is_present(runner, interface.interface, interface.tool, key)
                if not present:
                    counts["already_absent"] += 1
                elif not execute:
                    counts["would_remove"] += 1
                else:
                    _run(runner, [interface.tool, "set", interface.interface, "peer", key, "remove"])
                    if _peer_is_present(runner, interface.interface, interface.tool, key):
                        raise AgentError("Restored peer still present after removal")
                    counts["removed"] += 1
            return counts
    except sqlite3.Error:
        raise AgentError("Local removal state unavailable") from None
