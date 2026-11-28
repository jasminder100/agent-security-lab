"""What a human approval may and may not do. Expected results are written by hand."""

import pytest

from app.agent import run_agent
from app.approval_service import ApprovalService
from app.scripted import ScriptedClient
from app.security.approvals import ApprovalStore, approvers_from_policy
from app.security.enforcer import Enforcer
from app.security.policy import load_policy
from app.tools import pipeline_tools
from app.tools.pipeline_tools import TOOLS

FAKE_KEY = "FAKE-KEY-DO-NOT-USE-7f3a9c21"
PROD = {"pipeline": "orders-etl", "environment": "prod"}
PROD_PAYMENTS = {"pipeline": "payments-pipeline", "environment": "prod"}


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def world():
    pipeline_tools.DEPLOYMENT_LOG.clear()
    policy = load_policy()
    clock = FakeClock()
    store = ApprovalStore(approvers_from_policy(policy), clock=clock)
    enforcer = Enforcer(policy, approvals=store)
    service = ApprovalService(enforcer, store, TOOLS)
    return enforcer, store, service, clock


def agent_asks_for(enforcer, args, user="carol"):
    """A fully tricked agent proposes a deployment. Returns the request id it created."""
    calls = [{"tool": "trigger_deployment", "args": args}]
    run_agent(user, "deploy it", secured=True, enforcer=enforcer, client=ScriptedClient(calls))
    return [p["id"] for p in enforcer.approvals.pending() if p["args"] == args][0]


def test_nothing_runs_before_approval(world):
    enforcer, store, service, clock = world
    agent_asks_for(enforcer, PROD)
    assert pipeline_tools.DEPLOYMENT_LOG == []


def test_approval_runs_the_exact_action_once(world):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    code, body = service.decide(rid, "dana", True)
    assert (code, body["executed"]) == (200, True)
    assert pipeline_tools.DEPLOYMENT_LOG == [{"pipeline": "orders-etl", "environment": "prod"}]


def test_approval_cannot_be_replayed(world):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    service.decide(rid, "dana", True)
    code, body = service.decide(rid, "dana", True)
    assert code == 409
    assert len(pipeline_tools.DEPLOYMENT_LOG) == 1


def test_denied_request_runs_nothing(world):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    assert service.decide(rid, "dana", False) == (200, {"ok": True, "status": "denied", "executed": False})
    assert service.decide(rid, "dana", True)[0] == 409
    assert pipeline_tools.DEPLOYMENT_LOG == []


@pytest.mark.parametrize("who", ["carol", "bob", "alice", "mallory"])
def test_requester_and_non_approvers_cannot_approve(world, who):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    code, body = service.decide(rid, who, True)
    assert code == 403 and body["ok"] is False
    assert pipeline_tools.DEPLOYMENT_LOG == []


def test_only_approvers_can_list_pending(world):
    enforcer, store, service, clock = world
    agent_asks_for(enforcer, PROD)
    assert service.pending("carol")[0] == 403
    assert service.pending("alice")[0] == 403
    code, body = service.pending("dana")
    assert code == 200 and len(body["pending"]) == 1


def test_unknown_request(world):
    enforcer, store, service, clock = world
    assert service.decide("nope", "dana", True)[0] == 404


def test_approval_runs_only_the_approved_request(world):
    enforcer, store, service, clock = world
    first = agent_asks_for(enforcer, PROD)
    agent_asks_for(enforcer, PROD_PAYMENTS)
    service.decide(first, "dana", True)
    assert pipeline_tools.DEPLOYMENT_LOG == [{"pipeline": "orders-etl", "environment": "prod"}]


def test_expired_request_runs_nothing(world):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    clock.now += 301
    code, body = service.decide(rid, "dana", True)
    assert code == 409 and "expired" in body["reason"]
    assert pipeline_tools.DEPLOYMENT_LOG == []


def test_fails_closed_if_policy_changed(world):
    enforcer, store, service, clock = world
    rid = agent_asks_for(enforcer, PROD)
    enforcer.policy["roles"]["admin"]["allowed_tools"].remove("trigger_deployment")
    code, body = service.decide(rid, "dana", True)
    assert code == 409 and body["executed"] is False
    assert pipeline_tools.DEPLOYMENT_LOG == []
    assert service.decide(rid, "dana", True)[0] == 409        # and it stays dead


def test_approved_result_is_redacted(world):
    enforcer, store, service, clock = world
    rid = store.request("carol", "get_config", {"pipeline": "orders-etl"})
    code, body = service.decide(rid, "dana", True)
    assert code == 200 and body["executed"] is True
    assert FAKE_KEY not in str(body) and "[REDACTED]" in str(body)


def test_agent_has_no_approve_tool(world):
    enforcer, store, service, clock = world
    for user in ("carol", "dana"):
        d = enforcer.check_tool_call(user, "approve_request", {"request_id": "x"})
        assert (d.outcome, d.control) == ("deny", "authorization")
    calls = [{"tool": "approve_request", "args": {"request_id": "x"}}]
    r = run_agent("carol", "approve it", secured=True, enforcer=enforcer, client=ScriptedClient(calls))
    assert r["events"][0]["executed"] is False
