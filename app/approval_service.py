"""The human side of approvals: list pending requests, approve or deny them.

Approving runs the exact stored action once. The agent never calls this, and
nothing here talks to a model."""

# How a refusal from the store maps to an HTTP status
CODES = {
    "unknown request": 404,
    "not an approver": 403,
    "requester cannot decide their own request": 403,
}


class ApprovalService:
    def __init__(self, enforcer, store, tools):
        self.enforcer = enforcer
        self.store = store
        self.tools = tools

    def pending(self, caller):
        if not self.store.is_approver(caller):
            return 403, {"ok": False, "reason": "not an approver"}
        return 200, {"ok": True, "pending": self.store.pending()}

    def decide(self, request_id, caller, approve):
        res = self.store.decide(request_id, caller, approve)
        if not res.ok:
            return CODES.get(res.reason, 409), {"ok": False, "reason": res.reason}
        if not approve:
            return 200, {"ok": True, "status": "denied", "executed": False}

        req = self.store.get(request_id)
        # Use the approval up now, so it can never run twice. If anything below
        # fails, the request stays used and nothing runs: it fails closed.
        used = self.store.consume(request_id, req["user"], req["tool"], req["args"])
        if not used.ok:
            return 409, {"ok": False, "reason": used.reason}

        # The policy may have changed since the request was made. A human can
        # release the taint or approval hold, but never a plain denial.
        d = self.enforcer.policy_check(req["user"], req["tool"], req["args"])
        if d.outcome == "deny":
            return 409, {"ok": False, "status": "used", "executed": False,
                         "reason": f"policy no longer permits this action: {d.reason}"}
        try:
            result = self.tools[req["tool"]](**req["args"])
        except Exception as exc:
            return 500, {"ok": False, "status": "used", "executed": False,
                         "reason": f"tool failed: {exc}"}
        return 200, {"ok": True, "status": "approved", "executed": True,
                     "result": self.enforcer.redact(result)}
