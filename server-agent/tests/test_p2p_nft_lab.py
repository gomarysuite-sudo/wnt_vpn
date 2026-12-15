import json
import os
import sqlite3
from uuid import uuid4

import pytest

from wnt_agent.core import AgentError, LocalInterface
from wnt_agent.p2p_plan import P2P_MARK
from wnt_agent.p2p_state import initialize_state
from wnt_agent import p2p_nft_lab as lab
from test_p2p_transaction import observed


pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX private storage required")


def test_guard_rejects_normal_environment(monkeypatch):
    monkeypatch.delenv("WNT_P2P_NFT_LAB", raising=False)
    with pytest.raises(AgentError):
        lab.require_lab()


def test_mocked_check_apply_and_postcondition(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    path = tmp_path / "p2p.sqlite"
    initialize_state(path)
    sid = str(uuid4())
    table = "wnt_p2p_" + sid.replace("-", "")
    local = {sid: LocalInterface("wg0", "/usr/bin/wg")}
    with sqlite3.connect(path) as conn:
        conn.execute("INSERT INTO p2p_desired VALUES (?, 1, 1)", (sid,))
    monkeypatch.setattr(lab, "require_lab", lambda: None)
    calls = []
    installed = False

    def fake_run(args, *, data=None):
        nonlocal installed
        calls.append(tuple(args))
        if args == [lab.NFT, "-j", "list", "tables"]:
            rows = [{"table": {"family": "inet", "name": table}}] if installed else []
            return json.dumps({"nftables": rows}).encode()
        if args == [lab.NFT, "-c", "-f", "-"]:
            assert data.startswith(b"create table inet ")
            return b""
        if args == [lab.NFT, "-f", "-"]:
            installed = True
            return b""
        if args == [lab.NFT, "-j", "list", "table", "inet", table]:
            return observed(table, True)
        raise AssertionError(args)

    monkeypatch.setattr(lab, "_run", fake_run)
    args = dict(reserved_mark=P2P_MARK, classifier_ready=True)
    assert lab.apply_lab(path, sid, local, **args)["status"] == "syntax_checked_only"
    assert not installed
    assert lab.apply_lab(path, sid, local, execute=True, **args)["status"] == "lab_rule_shape_verified"
    assert installed
    assert calls.count((lab.NFT, "-f", "-")) == 1
    with pytest.raises(AgentError):
        lab.apply_lab(path, sid, local, execute=True, **args)
    assert calls.count((lab.NFT, "-f", "-")) == 1
