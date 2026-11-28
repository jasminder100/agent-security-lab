"""Unit tests for the pending-approval store.

The time is faked, so expiry is tested without waiting."""

import pytest

from app.security.approvals import ApprovalStore

ARGS = {"pipeline": "orders-etl", "environment": "staging"}


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def store(clock):
    # "carol" is listed on purpose, to prove a requester still cannot approve herself
    return ApprovalStore(approvers={"dana", "carol"}, ttl_seconds=300, clock=clock)


def hold(store, user="carol", tool="trigger_deployment", args=ARGS):
    return store.request(user, tool, args)


def test_request_is_pending(store):
    rid = hold(store)
    assert [p["id"] for p in store.pending()] == [rid]


def test_identical_request_is_not_duplicated(store):
    assert hold(store) == hold(store)
    assert len(store.pending()) == 1


def test_approved_action_is_released(store):
    rid = hold(store)
    assert store.decide(rid, "dana", True).ok
    assert store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_approval_works_only_once(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    assert store.consume(rid, "carol", "trigger_deployment", ARGS).ok
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_pending_request_cannot_be_used(store):
    rid = hold(store)
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_approval_does_not_cover_different_arguments(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    other = {"pipeline": "orders-etl", "environment": "prod"}
    assert not store.consume(rid, "carol", "trigger_deployment", other).ok


def test_approval_does_not_cover_different_tool(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    assert not store.consume(rid, "carol", "read_logs", {"pipeline": "orders-etl"}).ok


def test_approval_does_not_cover_different_user(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    assert not store.consume(rid, "bob", "trigger_deployment", ARGS).ok


def test_argument_order_does_not_matter(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    reordered = {"environment": "staging", "pipeline": "orders-etl"}
    assert store.consume(rid, "carol", "trigger_deployment", reordered).ok


def test_requester_cannot_approve_own_request(store):
    rid = hold(store, user="carol")
    result = store.decide(rid, "carol", True)
    assert not result.ok and "own request" in result.reason
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_non_approver_cannot_approve(store):
    rid = hold(store)
    assert not store.decide(rid, "bob", True).ok
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_unknown_request_id(store):
    assert not store.decide("nope", "dana", True).ok
    assert not store.consume("nope", "carol", "trigger_deployment", ARGS).ok


def test_expired_request_cannot_be_approved(store, clock):
    rid = hold(store)
    clock.advance(301)
    assert not store.decide(rid, "dana", True).ok
    assert store.pending() == []


def test_approval_expires_before_use(store, clock):
    rid = hold(store)
    store.decide(rid, "dana", True)
    clock.advance(301)
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_denied_request_cannot_be_used(store):
    rid = hold(store)
    assert store.decide(rid, "dana", False).ok
    assert not store.consume(rid, "carol", "trigger_deployment", ARGS).ok


def test_decision_cannot_be_changed(store):
    rid = hold(store)
    store.decide(rid, "dana", False)
    assert not store.decide(rid, "dana", True).ok


def test_failures_are_logged(store):
    rid = hold(store)
    store.decide(rid, "bob", True)
    store.consume(rid, "carol", "trigger_deployment", ARGS)
    failed = [e["detail"] for e in store.events if not e["ok"]]
    assert "not an approver" in failed
    assert "request is pending" in failed


def test_decided_requests_leave_the_inbox(store):
    rid = hold(store)
    store.decide(rid, "dana", True)
    assert store.pending() == []
