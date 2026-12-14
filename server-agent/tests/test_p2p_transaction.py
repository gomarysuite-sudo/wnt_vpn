import json
import os
import sqlite3
from uuid import uuid4

import pytest

from wnt_agent.core import AgentError, LocalInterface
from wnt_agent.p2p_plan import P2P_MARK
from wnt_agent.p2p_state import initialize_state
from wnt_agent.p2p_transaction import prepare_transaction, verify_table_observation

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX private storage required")


def observed(table, block):
    rows = [{"metainfo": {"json_schema_version": 1}},
            {"table": {"family": "inet", "name": table, "handle": 1}},
            {"chain": {"family": "inet", "table": table, "name": "forward",
                       "type": "filter", "hook": "forward", "prio": -5,
                       "policy": "accept", "handle": 2}}]
    if block:
        for direction in ("iifname", "oifname"):
            rows.append({"rule": {"family": "inet", "table": table,
                         "chain": "forward", "handle": 3 + len(rows), "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": direction}}, "right": "wg0"}},
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, P2P_MARK]},
                           "right": P2P_MARK}},
                {"counter": {"packets": 12, "bytes": 900}}, {"drop": None},
            ]}})
    return json.dumps({"nftables": rows}).encode()


def test_exclusive_create_and_scoped_replacement(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / "p2p.sqlite"
    initialize_state(path)
    sid = str(uuid4())
    local = {sid: LocalInterface("wg0", "/usr/bin/wg")}
    args = dict(reserved_mark=P2P_MARK, classifier_ready=True)
    with pytest.raises(AgentError):
        prepare_transaction(path, sid, local, observed_table=None, absence_confirmed=True, **args)
    # Fixture seeds trusted desired state; signature acceptance is tested separately.
    with sqlite3.connect(path) as conn:
        conn.execute("INSERT INTO p2p_desired VALUES (?, 2, 1)", (sid,))
    first = prepare_transaction(path, sid, local, observed_table=None, absence_confirmed=True, **args)
    assert first.batch.startswith("create table inet ")
    assert first.batch.count("counter drop") == 2
    assert "delete" not in first.batch and "flush" not in first.batch
    live = observed(first.table, True)
    verify_table_observation(first, live, local, reserved_mark=P2P_MARK)
    with pytest.raises(AgentError):
        prepare_transaction(path, sid, local, observed_table=live, **args)
    with pytest.raises(AgentError):
        prepare_transaction(path, sid, local, observed_table=None, **args)
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE p2p_desired SET revision=3, block_p2p=0 WHERE server_id=?", (sid,))
    replacement = prepare_transaction(path, sid, local, observed_table=live,
                                      previous_owned=(2, True), **args)
    assert replacement.batch.startswith("delete table inet " + first.table + "\ncreate table inet ")
    assert "counter drop" not in replacement.batch
    verify_table_observation(replacement, observed(first.table, False), local, reserved_mark=P2P_MARK)
    with pytest.raises(AgentError):
        verify_table_observation(replacement, live, local, reserved_mark=P2P_MARK)
    drift = json.loads(live)
    drift["nftables"][-1]["rule"]["expr"][-1] = {"accept": None}
    with pytest.raises(AgentError):
        prepare_transaction(path, sid, local, observed_table=json.dumps(drift).encode(),
                            previous_owned=(2, True), **args)
    with pytest.raises(AgentError):
        prepare_transaction(path, sid, local, observed_table=live, previous_owned=(4, True), **args)
