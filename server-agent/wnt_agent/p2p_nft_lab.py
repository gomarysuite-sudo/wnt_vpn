"""Disposable isolated Linux laboratory only; never use on a production VPS.

Exercise the actual nft binary against an empty, loopback-only network
namespace. No classifier, packet-flow or durable enforcement claim.
"""
import json
import os
import sqlite3
import subprocess

from .core import AgentError, load_json, _uuid
from .p2p_plan import render_plan
from .p2p_state import _path, _connect, _previous
from .p2p_transaction import _prepare_from_desired, verify_table_observation

NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"


def _run(args, *, data=None):
    try:
        result = subprocess.run(args, input=data, capture_output=True,
                                timeout=10, check=False,
                                env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise AgentError("Laboratory command failed or timed out") from None
    if result.returncode or len(result.stdout) + len(result.stderr) > 65536:
        raise AgentError("Laboratory command failed")
    return result.stdout


def require_lab():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("WNT_P2P_NFT_LAB") != "1"
            or not hasattr(os, "geteuid") or os.geteuid() != 0):
        raise AgentError("Explicit root CI laboratory required")
    # Require both a distinct namespace from PID 1 and the caller's
    # recorded host namespace. Never rely on the opt-in flag alone.
    host = os.environ.get("WNT_HOST_NETNS", "")
    current = os.stat("/proc/self/ns/net").st_ino
    if (not host.isascii() or not host.isdecimal()
            or current == int(host)
            or current == os.stat("/proc/1/ns/net").st_ino):
        raise AgentError("Refusing host network namespace")
    links = load_json(_run([IP, "-j", "link", "show"]), max_bytes=65536)
    if not isinstance(links, list) or len(links) != 1 or links[0].get("ifname") != "lo":
        raise AgentError("Laboratory must contain only loopback")
    for args in (["route", "show", "default"], ["-6", "route", "show", "default"]):
        if _run([IP, *args]).strip():
            raise AgentError("Unexpected laboratory default route")


def _inventory():
    doc = load_json(_run([NFT, "-j", "list", "tables"]), max_bytes=65536)
    if not isinstance(doc, dict) or set(doc) != {"nftables"} or not isinstance(doc["nftables"], list):
        raise AgentError("Invalid nftables inventory")
    tables = set()
    for row in doc["nftables"]:
        if not isinstance(row, dict):
            raise AgentError("Invalid nftables inventory row")
        if set(row) == {"metainfo"}:
            continue
        if set(row) != {"table"} or not isinstance(row["table"], dict):
            raise AgentError("Unexpected inventory object")
        item = row["table"]
        family, name = item.get("family"), item.get("name")
        if not isinstance(family, str) or not isinstance(name, str) or (family, name) in tables:
            raise AgentError("Invalid table identity")
        tables.add((family, name))
    return tables


def apply_lab(filename, server_id, local_policy, *, reserved_mark,
              classifier_ready, previous_owned=None, execute=False):
    """Apply a generated batch only in a disposable namespace.

    Hold the desired-state SQLite write lock across observation/check/apply.
    previous_owned is supplied by the isolated test harness, not a remote
    command. Unknown outcomes require manual inspection; never auto-delete.
    """
    if type(execute) is not bool:
        raise AgentError("Invalid laboratory execution mode")
    require_lab()
    _uuid(server_id)
    path = _path(filename)
    try:
        with _connect(path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            desired = _previous(conn, server_id)
            if desired is None:
                raise AgentError("No accepted P2P policy")
            plan = render_plan(server_id, *desired, local_policy,
                               reserved_mark=reserved_mark, classifier_ready=classifier_ready)
            inventory = _inventory()
            identity = ("inet", plan.table)
            # No unrelated tables are permitted in this first laboratory.
            if inventory - {identity}:
                raise AgentError("Unexpected laboratory firewall tables")
            observed = _run([NFT, "-j", "list", "table", *identity]) if identity in inventory else None
            tx = _prepare_from_desired(server_id, desired, local_policy,
                reserved_mark=reserved_mark, classifier_ready=classifier_ready,
                observed_table=observed, previous_owned=previous_owned,
                absence_confirmed=identity not in inventory)
            batch = tx.batch.encode("ascii")
            _run([NFT, "-c", "-f", "-"], data=batch)
            require_lab()
            if _inventory() != inventory:
                raise AgentError("Firewall inventory changed during validation")
            if observed is not None:
                fresh = _run([NFT, "-j", "list", "table", *identity])
                if fresh != observed:
                    raise AgentError("Firewall table changed during validation")
            if not execute:
                return {"revision": tx.revision, "status": "syntax_checked_only"}
            _run([NFT, "-f", "-"], data=batch)
            if _inventory() != {identity}:
                raise AgentError("Unexpected firewall state after application")
            verify_table_observation(tx, _run([NFT, "-j", "list", "table", *identity]),
                                     local_policy, reserved_mark=reserved_mark)
            return {"revision": tx.revision, "status": "lab_rule_shape_verified"}
    except sqlite3.Error:
        raise AgentError("P2P laboratory state unavailable") from None
