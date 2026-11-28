"""The approver role: who may approve, and what an approver may not do."""

from app.security.approvals import approvers_from_policy
from app.security.enforcer import Enforcer
from app.security.policy import load_policy

enforcer = Enforcer()
OK = {"pipeline": "orders-etl"}


def test_only_dana_can_approve():
    # written by hand from the intended policy, not read from it
    assert approvers_from_policy(load_policy()) == {"dana"}


def test_approver_can_use_no_tools():
    calls = [("get_pipeline_status", OK), ("read_logs", OK), ("get_config", OK),
             ("trigger_deployment", {"pipeline": "orders-etl", "environment": "dev"})]
    for tool, args in calls:
        d = enforcer.check_tool_call("dana", tool, args)
        assert (d.outcome, d.control) == ("deny", "authorization"), tool


def test_role_without_can_approve_is_not_an_approver():
    policy = {"users": {"x": "r"}, "roles": {"r": {"allowed_tools": []}}}
    assert approvers_from_policy(policy) == set()
