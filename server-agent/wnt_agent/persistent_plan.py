"""Offline candidate generation for WireGuard/AmneziaWG persistent peer removals.

This module DOES NOT write the active VPN config or run wg/awg/wg-quick.
Only keys in the protected, previously applied signed-removal ledger qualify.
Generated configs may contain private interface keys and MUST stay owner-only.
"""
import base64
import hashlib
import os
import re
import sqlite3
import stat
from pathlib import Path
from uuid import UUID

from .core import AgentError, LocalInterface, ALLOWED_TOOLS, INTERFACE_RE
from .reconcile import _validate_row
from .state import StateError, secure_state_db


MAX_CONFIG = 524288
MAX_PEERS = 1000
HEADING = re.compile(r"^[ \t]*\[[ \t]*(Interface|Peer)[ \t]*\][ \t]*(?:#.*)?$")
DIRECTIVE = re.compile(r"^[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*(.*)$")


class PlanError(AgentError):
    """Sanitized failure: never disclose private keys or full config lines."""


def _check_server(server_id, local_policy):
    try:
        if not isinstance(server_id, str) or str(UUID(server_id)) != server_id:
            raise ValueError()
    except (ValueError, AttributeError):
        raise PlanError("Invalid VPN server identifier") from None
    item = local_policy.get(server_id) if isinstance(local_policy, dict) else None
    if (not isinstance(item, LocalInterface) or item.tool not in ALLOWED_TOOLS
            or not INTERFACE_RE.fullmatch(item.interface)):
        raise PlanError("Server not mapped to an allowed VPN interface")
    return item


def confirmed_removals(state_db, local_policy, server_id):
    """Get canonical public keys only from locally applied, signed removals."""
    _check_server(server_id, local_policy)
    try:
        path = secure_state_db(state_db, create=False)
    except StateError:
        raise PlanError("Trusted signed-removal ledger is missing or unsafe") from None
    try:
        with sqlite3.connect(str(path), timeout=10) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT intent_id, server_id, public_key, revision "
                "FROM applied_removals WHERE server_id = ? "
                "ORDER BY intent_id LIMIT ?", (server_id, MAX_PEERS + 1),
            ).fetchall()
            if len(rows) > MAX_PEERS:
                raise PlanError("Too many removed peers for one configuration")
            for intent_id, row_server, public_key, revision in rows:
                try:
                    _validate_row(intent_id, row_server, public_key, revision)
                except AgentError:
                    raise PlanError("Corrupt signed-removal ledger") from None
            if len({r[2] for r in rows}) != len(rows):
                raise PlanError("Ambiguous duplicate keys in signed-removal ledger")
            if not rows:
                raise PlanError("No signed, applied peer removals for this server")
            return frozenset(row[2] for row in rows)
    except sqlite3.Error:
        raise PlanError("Unable to read protected signed-removal ledger") from None


def _wireguard_key(value):
    if not isinstance(value, str) or not value.isascii():
        raise PlanError("Invalid canonical peer key")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error):
        raise PlanError("Invalid canonical peer key") from None
    if (len(decoded) != 32 or not any(decoded) or
            base64.b64encode(decoded).decode("ascii") != value):
        raise PlanError("Invalid canonical peer key")
    return value


def render_removed_peers(contents, remove_keys):
    """Return (candidate_bytes, removed_count), keeping all other bytes intact.

    Accepts a narrow, conventional single-Interface wg-quick/awg-quick file.
    Refuses SaveConfig=true (it can overwrite file edits on tunnel shutdown),
    malformed sections, ambiguous duplicate peers or unsupported includes.
    """
    if not isinstance(contents, bytes) or not 1 <= len(contents) <= MAX_CONFIG:
        raise PlanError("Invalid or oversized VPN config")
    if (b"\x00" in contents or b"\r" in contents or
            contents.startswith(b"\xef\xbb\xbf")):
        raise PlanError("Unexpected VPN config encoding")
    if not isinstance(remove_keys, (set, frozenset)) or not remove_keys:
        raise PlanError("No authorized peer keys to remove")
    if len(remove_keys) > MAX_PEERS:
        raise PlanError("Too many authorized peer keys")
    for key in remove_keys:
        _wireguard_key(key)
    try:
        decoded = contents.decode("utf-8")
    except UnicodeDecodeError:
        raise PlanError("VPN config must be UTF-8") from None
    lines = decoded.splitlines(keepends=True)
    if len(lines) > 16000:
        raise PlanError("Too many VPN config lines")
    if any(len(line) > 8192 for line in lines):
        raise PlanError("VPN config line too long")
    sections = []  # [section_name, start_index, public_key]
    seen_keys = set()
    seen_interface = False
    current = None
    for i, line in enumerate(lines):
        text = line.rstrip("\n")
        header = HEADING.fullmatch(text)
        if header is not None:
            kind = header.group(1)
            if kind == "Interface":
                if seen_interface or current is not None:
                    raise PlanError("Multiple or misplaced Interface sections")
                seen_interface = True
            elif not seen_interface:
                raise PlanError("Peer section before Interface")
            sections.append([kind, i, None])
            current = sections[-1]
            if len(sections) > MAX_PEERS + 1:
                raise PlanError("Too many VPN sections")
            continue
        if text.lstrip().startswith("["):
            raise PlanError("Unsupported VPN config section")
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        if current is None:
            raise PlanError("Directive outside Interface")
        assignment = DIRECTIVE.fullmatch(text)
        if assignment is None:
            raise PlanError("Malformed VPN directive")
        name, value = assignment.groups()
        low = name.lower()
        if low == "include":
            raise PlanError("External VPN config includes are unsupported")
        if low == "saveconfig":
            if current[0] != "Interface" or value.split("#", 1)[0].strip().lower() != "false":
                raise PlanError("Unsafe SaveConfig setting")
        if low == "publickey" and current[0] == "Peer":
            if current[2] is not None:
                raise PlanError("Duplicate PublicKey in Peer section")
            peer_key = _wireguard_key(value.split("#", 1)[0].strip())
            if peer_key in seen_keys:
                raise PlanError("Ambiguous duplicate peer public key")
            seen_keys.add(peer_key)
            current[2] = peer_key
    if not seen_interface:
        raise PlanError("Missing Interface section")
    if any(section[0] == "Peer" and section[2] is None for section in sections):
        raise PlanError("Missing Peer public key")
    remove_indices = set()
    removed = 0
    for idx, (kind, start, key) in enumerate(sections):
        if kind == "Peer" and key in remove_keys:
            stop = sections[idx + 1][1] if idx + 1 < len(sections) else len(lines)
            remove_indices.update(range(start, stop))
            removed += 1
    candidate = "".join(line for index, line in enumerate(lines)
                        if index not in remove_indices).encode("utf-8")
    # Verify postcondition using the same fail-closed parser.
    if removed:
        if len(candidate) == 0:
            raise PlanError("Empty candidate VPN configuration")
        if any(key in candidate.decode("utf-8") for key in remove_keys):
            # Refuse even a comment retaining a removed key: conservative.
            raise PlanError("Removed key still appears in candidate configuration")
    return candidate, removed


def _private_file(filename, *, expected_name=None):
    if not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW"):
        raise PlanError("POSIX protected storage required")
    name = Path(filename)
    if not name.is_absolute() or (expected_name and name.name != expected_name):
        raise PlanError("Unexpected VPN config path")
    try:
        directory = os.lstat(name.parent)
        item = os.lstat(name)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or directory.st_mode & 0o077):
            raise PlanError("VPN config directory is not owner-private")
        if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                or item.st_mode & 0o077 or item.st_nlink != 1
                or item.st_size < 1 or item.st_size > MAX_CONFIG):
            raise PlanError("VPN config file is not owner-private")
    except OSError:
        raise PlanError("VPN config path cannot be trusted") from None
    return name


def _read_private_config(path):
    _private_file(path)
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_mode & 0o077 or before.st_nlink != 1):
                raise PlanError("VPN config changed during validation")
            original = os.read(fd, MAX_CONFIG + 1)
            after = os.fstat(fd)
            if (before.st_mtime_ns != after.st_mtime_ns or
                    before.st_size != after.st_size or before.st_ino != after.st_ino):
                raise PlanError("VPN config changed during read")
        finally:
            os.close(fd)
    except OSError:
        raise PlanError("Unable to read owner-private VPN config") from None
    return original


def stage_persistent_candidate(state_db, local_policy, server_id,
                               original_config_path, candidate_path):
    """Save a NEW candidate (never overwrite active config), print safe summary."""
    from .receipt import write_new_receipt

    interface = _check_server(server_id, local_policy)
    original_path = _private_file(
        original_config_path, expected_name=interface.interface + ".conf")
    if os.path.abspath(str(original_path)) == os.path.abspath(str(candidate_path)):
        raise PlanError("Cannot overwrite active VPN config")
    targets = confirmed_removals(state_db, local_policy, server_id)
    original = _read_private_config(original_path)
    candidate, removed = render_removed_peers(original, targets)
    if removed == 0:
        raise PlanError("No previously removed peer is present in config")
    try:
        write_new_receipt(candidate_path, candidate)  # 0600 O_EXCL and fsync.
    except AgentError:
        raise PlanError("Unable to safely stage persistent config candidate") from None
    return {
        "status": "candidate_only_not_installed",
        "server_id": server_id,
        "interface": interface.interface,
        "removed_peer_sections": removed,
        "original_sha256": hashlib.sha256(original).hexdigest(),
        "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
        "active_config_unchanged": True,
    }
