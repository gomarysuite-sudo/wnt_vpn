"""Offline atomic nftables transaction planning for a dedicated WNT table.

No subprocess, kernel writes, ownership discovery or live enforcement claim.
The future installer must obtain fresh observations under its local lock and
ensure other privileged firewall managers cannot race the operation.
"""
from dataclasses import dataclass

from .core import AgentError, load_json
from .p2p_plan import P2P_MARK, render_plan
from .p2p_state import read_desired


@dataclass(frozen=True)
class FirewallTransaction:
    server_id: str
    revision: int
    block_p2p: bool
    table: str
    batch: str
    candidate_sha256: str


def _check_table_observation(blob, plan, interface):
    """Match only the expected table, base chain and exact rule expressions.

    Accept nft JSON handles and changing aggregate packet/byte counters.
    Reject additional objects, expressions, flags or unknown schema fields.
    The input must be a fresh local nft list-table result, not a remote job.
    """
    doc = load_json(blob, max_bytes=65536)
    if not isinstance(doc, dict) or set(doc) != {"nftables"}:
        raise AgentError("Invalid nftables observation")
    rows = doc["nftables"]
    if not isinstance(rows, list) or not 2 <= len(rows) <= 5:
        raise AgentError("Unexpected nftables objects")
    if isinstance(rows[0], dict) and set(rows[0]) == {"metainfo"}:
        if not isinstance(rows[0]["metainfo"], dict):
            raise AgentError("Invalid nftables metadata")
        rows = rows[1:]
    expected = [
        {"table": {"family": "inet", "name": plan.table}},
        {"chain": {"family": "inet", "table": plan.table, "name": "forward",
                   "type": "filter", "hook": "forward", "prio": -5,
                   "policy": "accept"}},
    ]
    if plan.block_p2p:
        for direction in ("iifname", "oifname"):
            expected.append({"rule": {"family": "inet", "table": plan.table,
                "chain": "forward", "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": direction}},
                               "right": interface}},
                    {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, P2P_MARK]},
                               "right": P2P_MARK}},
                    {"counter": {"packets": 0, "bytes": 0}},
                    {"drop": None},
                ]}})
    if len(rows) != len(expected):
        raise AgentError("Unexpected objects in dedicated P2P table")
    for row, want in zip(rows, expected):
        if not isinstance(row, dict) or set(row) != set(want):
            raise AgentError("Unexpected P2P table object")
        kind = next(iter(want))
        if not isinstance(row[kind], dict):
            raise AgentError("Invalid P2P table object")
        item = dict(row[kind])
        if "handle" in item:
            handle = item.pop("handle")
            if type(handle) is not int or handle < 0:
                raise AgentError("Invalid nftables handle")
        if kind == "rule":
            expr = item.get("expr")
            if not isinstance(expr, list) or len(expr) != 4:
                raise AgentError("Unexpected P2P rule expressions")
            counter = expr[2]
            if not isinstance(counter, dict) or set(counter) != {"counter"}:
                raise AgentError("Unexpected P2P counter")
            values = counter["counter"]
            if (not isinstance(values, dict) or set(values) != {"packets", "bytes"}
                    or any(type(v) is not int or v < 0 for v in values.values())):
                raise AgentError("Invalid P2P counter")
            item["expr"] = expr[:2] + [{"counter": {"packets": 0, "bytes": 0}}] + expr[3:]
        if item != want[kind]:
            raise AgentError("Dedicated P2P table differs from expected rules")


def prepare_transaction(filename, server_id, local_policy, *,
                        reserved_mark, classifier_ready, observed_table,
                        previous_owned=None, absence_confirmed=False):
    """Build a batch from durable desired state, not from caller-supplied rules.

    previous_owned is trusted local (revision, block) ownership state from a
    future installer journal. Never infer ownership from a matching name.
    Absence must be confirmed by local inventory, not by a failed command.
    All returned commands must be submitted as ONE nft batch; a failed batch
    rolls back in the kernel. No automatic rollback after ambiguous outcomes.
    """
    desired = read_desired(filename, server_id)
    return _prepare_from_desired(server_id, desired, local_policy,
        reserved_mark=reserved_mark, classifier_ready=classifier_ready,
        observed_table=observed_table, previous_owned=previous_owned,
        absence_confirmed=absence_confirmed)


def _prepare_from_desired(server_id, desired, local_policy, *,
                          reserved_mark, classifier_ready, observed_table,
                          previous_owned=None, absence_confirmed=False):
    if desired is None:
        raise AgentError("No accepted P2P policy")
    revision, block = desired
    plan = render_plan(server_id, revision, block, local_policy,
                       reserved_mark=reserved_mark, classifier_ready=classifier_ready)
    if type(absence_confirmed) is not bool:
        raise AgentError("Invalid table absence evidence")
    previous = None
    if previous_owned is not None:
        if (type(previous_owned) is not tuple or len(previous_owned) != 2
                or type(previous_owned[0]) is not int
                or not 0 <= previous_owned[0] <= revision
                or type(previous_owned[1]) is not bool
                or (previous_owned[0] == revision and previous_owned[1] != block)):
            raise AgentError("Invalid owned P2P revision")
        previous = render_plan(server_id, *previous_owned, local_policy,
                               reserved_mark=reserved_mark, classifier_ready=True)
    if observed_table is None:
        if not absence_confirmed:
            raise AgentError("P2P table absence not confirmed")
    else:
        if absence_confirmed or previous is None:
            raise AgentError("Refusing replacement of unowned P2P table")
        _check_table_observation(observed_table, previous, local_policy[server_id].interface)
    # Exclusive create prevents accidental adoption of an existing table.
    # Delete and recreate only the exact previously owned table in one batch.
    commands = []
    if observed_table is not None:
        commands.append(f"delete table inet {plan.table}")
    commands.append(f"create table inet {plan.table}")
    commands.append(f"add chain inet {plan.table} forward "
                    "{ type filter hook forward priority -5; policy accept; }")
    if block:
        for direction in ("iifname", "oifname"):
            commands.append(f'add rule inet {plan.table} forward {direction} '
                            f'"{local_policy[server_id].interface}" '
                            f'ct mark & 0x{P2P_MARK:08x} == 0x{P2P_MARK:08x} counter drop')
    return FirewallTransaction(server_id, revision, block, plan.table,
                               "\n".join(commands) + "\n", plan.sha256)


def verify_table_observation(transaction, blob, local_policy, *, reserved_mark):
    """Validate matching rule shape only, not classifier health or P2P traffic."""
    if not isinstance(transaction, FirewallTransaction):
        raise AgentError("Invalid P2P transaction")
    plan = render_plan(transaction.server_id, transaction.revision,
                       transaction.block_p2p, local_policy,
                       reserved_mark=reserved_mark, classifier_ready=True)
    if transaction.table != plan.table or transaction.candidate_sha256 != plan.sha256:
        raise AgentError("P2P transaction does not match local policy")
    _check_table_observation(blob, plan, local_policy[transaction.server_id].interface)
