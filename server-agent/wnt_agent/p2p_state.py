"""Durable accepted P2P intent; never evidence of firewall application.

Use a separately provisioned owner-private SQLite file. The operator must
protect its parent and backups from deletion or rollback. No kernel changes.
"""
from pathlib import Path
import sqlite3

from .core import AgentError, _uuid
from .p2p_policy import prepare_signed_plan
from .state import StateError, secure_state_db


SCHEMA = """CREATE TABLE p2p_desired (
    server_id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 0 AND 2147483647),
    block_p2p INTEGER NOT NULL CHECK(block_p2p IN (0, 1))
)"""


def _path(filename, *, create=False):
    try:
        path = secure_state_db(filename, create=create)
        if path.stat().st_nlink != 1:
            raise StateError("Hardlinked state file")
        return path
    except (StateError, OSError):
        raise AgentError("P2P state storage unavailable or unsafe") from None


def _connect(path):
    # mode=rw is essential: sqlite must not silently recreate a lost ledger.
    return sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True, timeout=10)


def initialize_state(filename):
    """Explicit one-time operator bootstrap; refuse existing databases."""
    path = Path(filename)
    if path.exists() or path.is_symlink():
        raise AgentError("P2P state already exists")
    path = _path(path, create=True)
    try:
        with _connect(path) as conn:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(SCHEMA)
            conn.commit()
    except sqlite3.Error:
        raise AgentError("P2P state initialization failed") from None


def _previous(conn, server_id):
    row = conn.execute("SELECT revision, block_p2p FROM p2p_desired WHERE server_id = ?",
                       (server_id,)).fetchone()
    if row is None:
        return None
    revision, block = row
    if type(revision) is not int or not 0 <= revision <= 2147483647 or type(block) is not int or block not in (0, 1):
        raise AgentError("Invalid persisted P2P revision")
    return revision, bool(block)


def read_desired(filename, server_id):
    _uuid(server_id)
    path = _path(filename)
    try:
        with _connect(path) as conn:
            return _previous(conn, server_id)
    except sqlite3.Error:
        raise AgentError("P2P state read failed") from None


def accept_policy(filename, blob, trusted_public_key_pem, *, expected_server_id,
                  local_policy, reserved_mark, classifier_ready, now=None):
    """Atomically accept a verified revision and return an OFFLINE plan.

    The ledger is desired state only. It survives agent restart, but contains
    no applied revision. A future installer must lock this same ledger,
    confirm the current desired revision, reconcile the live owned table,
    and record authenticated observations separately.
    """
    _uuid(expected_server_id)
    path = _path(filename)
    try:
        with _connect(path) as conn:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            previous = _previous(conn, expected_server_id)
            plan = prepare_signed_plan(
                blob, trusted_public_key_pem, expected_server_id=expected_server_id,
                local_policy=local_policy, reserved_mark=reserved_mark,
                classifier_ready=classifier_ready, previous=previous, now=now)
            conn.execute("""INSERT INTO p2p_desired(server_id, revision, block_p2p)
                VALUES (?, ?, ?)
                ON CONFLICT(server_id) DO UPDATE SET revision=excluded.revision,
                block_p2p=excluded.block_p2p""",
                (plan.server_id, plan.revision, int(plan.block_p2p)))
            conn.commit()
            return plan
    except sqlite3.Error:
        raise AgentError("P2P state transaction failed") from None
