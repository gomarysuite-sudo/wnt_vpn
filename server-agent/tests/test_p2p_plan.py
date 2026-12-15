import hashlib
from uuid import uuid4

import pytest

from wnt_agent.core import AgentError, LocalInterface
from wnt_agent.p2p_plan import P2P_MARK, render_plan


@pytest.mark.parametrize("tool", ["/usr/bin/wg", "/usr/bin/awg"])
def test_scoped_dual_stack_candidate(tool):
    sid, other = str(uuid4()), str(uuid4())
    local = {sid: LocalInterface("vpn0", tool), other: LocalInterface("vpn1", tool)}
    args = {"reserved_mark": P2P_MARK, "classifier_ready": True}
    plan = render_plan(sid, 1, True, local, **args)
    assert plan.table == "wnt_p2p_" + sid.replace("-", "")
    assert plan.candidate.startswith("table inet ")
    assert 'iifname "vpn0"' in plan.candidate
    assert 'oifname "vpn0"' in plan.candidate
    assert plan.candidate.count("counter drop") == 2
    assert "vpn1" not in plan.candidate
    assert "policy accept" in plan.candidate
    assert "flush" not in plan.candidate
    assert "udp" not in plan.candidate and "dport" not in plan.candidate
    assert plan.sha256 == hashlib.sha256(plan.candidate.encode("ascii")).hexdigest()
    allowed = render_plan(sid, 2, False, local, **args)
    assert allowed.table == plan.table
    assert "counter drop" not in allowed.candidate


def test_refuse_untrusted_or_unready_inputs():
    sid = str(uuid4())
    local = {sid: LocalInterface("wg0", "/usr/bin/wg")}
    args = {"reserved_mark": P2P_MARK, "classifier_ready": True}
    for revision in (-1, True, 2147483648):
        with pytest.raises(AgentError):
            render_plan(sid, revision, True, local, **args)
    with pytest.raises(AgentError):
        render_plan(sid, 1, "true", local, **args)
    with pytest.raises(AgentError):
        render_plan(sid, 1, True, local, reserved_mark=P2P_MARK, classifier_ready=False)
    with pytest.raises(AgentError):
        render_plan(sid, 1, True, local, reserved_mark=1, classifier_ready=True)
    with pytest.raises(AgentError):
        render_plan(sid, 1, True, {}, **args)
    with pytest.raises(AgentError):
        render_plan(sid, 1, True, {sid: LocalInterface('wg0"; drop', "/usr/bin/wg")}, **args)
    with pytest.raises(AgentError):
        render_plan(sid, 1, True, {**local, str(uuid4()): local[sid]}, **args)
