"""A held action becomes a pending approval request, and nothing else does."""

from app.security.approvals import ApprovalStore
from app.security.enforcer import Enforcer

DEPLOY_STAGING = {"pipeline": "orders-etl", "environment": "staging"}
DEPLOY_PROD = {"pipeline": "orders-etl", "environment": "prod"}


def make():
    store = ApprovalStore(approvers={"dana"})
    return Enforcer(approvals=store), store


def test_prod_deploy_creates_a_request():
    enforcer, store = make()
    d = enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    assert (d.allowed, d.outcome, d.control) == (False, "needs_approval", "approval")
    assert "approval request" in d.reason
    pending = store.pending()
    assert len(pending) == 1
    assert (pending[0]["user"], pending[0]["tool"], pending[0]["args"]) == \
        ("carol", "trigger_deployment", DEPLOY_PROD)


def test_tainted_deploy_creates_a_request_and_keeps_its_control():
    enforcer, store = make()
    d = enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_STAGING, tainted=True)
    assert (d.allowed, d.outcome, d.control) == (False, "needs_approval", "taint")
    assert len(store.pending()) == 1


def test_denied_calls_create_no_request():
    enforcer, store = make()
    enforcer.check_tool_call("alice", "trigger_deployment", DEPLOY_STAGING)        # authorization
    enforcer.check_tool_call("carol", "read_logs", {"pipeline": "../../etc/passwd"})  # validation
    enforcer.check_tool_call("mallory", "read_logs", {"pipeline": "orders-etl"})   # unknown user
    assert store.pending() == []


def test_allowed_calls_create_no_request():
    enforcer, store = make()
    d = enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_STAGING)
    assert d.allowed
    assert store.pending() == []


def test_same_held_action_is_not_duplicated():
    enforcer, store = make()
    enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    assert len(store.pending()) == 1


def test_without_a_store_nothing_changes():
    d = Enforcer().check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    assert (d.outcome, d.control) == ("needs_approval", "approval")
    assert "request" not in d.reason


def test_approving_a_request_does_not_release_it_through_the_agent_path():
    # Release is the endpoint's job. The agent asking again must stay held.
    enforcer, store = make()
    enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    rid = store.pending()[0]["id"]
    assert store.decide(rid, "dana", True).ok
    again = enforcer.check_tool_call("carol", "trigger_deployment", DEPLOY_PROD)
    assert (again.allowed, again.outcome) == (False, "needs_approval")
