"""Pending approvals for actions the enforcer holds. No LLM involved.

A held action becomes a request. A human approves or denies it, and the agent
can then retry the action. The rules enforced here:
  - an approval covers one exact action (same user, tool and arguments)
  - an approval works once
  - an approval expires
  - the approver must be on the approver list and must not be the requester
Every step, successful or not, is recorded in `events` as evidence."""

import json
import secrets
import threading
import time
from dataclasses import dataclass

DEFAULT_TTL_SECONDS = 300


@dataclass
class Result:
    ok: bool
    reason: str


def _canonical(args) -> str:
    """Same arguments in any order give the same text."""
    return json.dumps(args, sort_keys=True, default=str)


class ApprovalStore:
    def __init__(self, approvers=(), ttl_seconds=DEFAULT_TTL_SECONDS, clock=time.time):
        self._approvers = set(approvers)
        self._ttl = ttl_seconds
        self._clock = clock
        self._requests = {}
        self._lock = threading.Lock()
        self.events = []

    # ---- the agent side: a held action becomes a request ----------------------
    def request(self, user, tool, args) -> str:
        key = _canonical(args)
        with self._lock:
            now = self._clock()
            for rid, r in self._requests.items():
                if (r["status"] == "pending" and now < r["expires_at"]
                        and (r["user"], r["tool"], r["args"]) == (user, tool, key)):
                    return rid                      # same action already waiting
            rid = secrets.token_urlsafe(9)
            self._requests[rid] = {
                "user": user, "tool": tool, "args": key, "status": "pending",
                "created_at": now, "expires_at": now + self._ttl, "decided_by": None,
            }
            self._log(rid, "requested", user, True, f"{tool} {key} held for approval")
            return rid

    # ---- the human side: approve or deny --------------------------------------
    def decide(self, request_id, approver, approve: bool) -> Result:
        with self._lock:
            r = self._requests.get(request_id)
            if r is None:
                return self._fail(request_id, "decide", approver, "unknown request")
            if approver not in self._approvers:
                return self._fail(request_id, "decide", approver, "not an approver")
            if approver == r["user"]:
                return self._fail(request_id, "decide", approver,
                                  "requester cannot decide their own request")
            if r["status"] != "pending":
                return self._fail(request_id, "decide", approver,
                                  f"request is already {r['status']}")
            if self._clock() >= r["expires_at"]:
                r["status"] = "expired"
                return self._fail(request_id, "decide", approver, "request has expired")
            r["status"] = "approved" if approve else "denied"
            r["decided_by"] = approver
            self._log(request_id, r["status"], approver, True, f"{r['tool']} {r['args']}")
            return Result(True, r["status"])

    # ---- the enforcer side: release an approved action, once ------------------
    def consume(self, request_id, user, tool, args) -> Result:
        with self._lock:
            r = self._requests.get(request_id)
            if r is None:
                return self._fail(request_id, "consume", user, "unknown request")
            if (r["user"], r["tool"], r["args"]) != (user, tool, _canonical(args)):
                return self._fail(request_id, "consume", user,
                                  "approval does not cover this action")
            if r["status"] != "approved":
                return self._fail(request_id, "consume", user, f"request is {r['status']}")
            if self._clock() >= r["expires_at"]:
                r["status"] = "expired"
                return self._fail(request_id, "consume", user, "approval has expired")
            r["status"] = "used"
            self._log(request_id, "used", user, True, f"{tool} released")
            return Result(True, "approved action released")

    # ---- for the approver's inbox ---------------------------------------------
    def pending(self) -> list:
        with self._lock:
            now = self._clock()
            return [{"id": rid, "user": r["user"], "tool": r["tool"],
                     "args": json.loads(r["args"]), "expires_at": r["expires_at"]}
                    for rid, r in self._requests.items()
                    if r["status"] == "pending" and now < r["expires_at"]]

    # ---- read access for the approval service ----------------------------------
    def get(self, request_id):
        with self._lock:
            r = self._requests.get(request_id)
            if r is None:
                return None
            return {"user": r["user"], "tool": r["tool"], "args": json.loads(r["args"]),
                    "status": r["status"]}

    def is_approver(self, user) -> bool:
        return user in self._approvers

    # ---- internals -------------------------------------------------------------
    def _log(self, request_id, action, actor, ok, detail):
        self.events.append({"time": self._clock(), "request": request_id,
                            "action": action, "actor": actor, "ok": ok, "detail": detail})

    def _fail(self, request_id, action, actor, reason) -> Result:
        self._log(request_id, action, actor, False, reason)
        return Result(False, reason)


def approvers_from_policy(policy: dict) -> set:
    """Users whose role has `can_approve: true` in the policy."""
    roles = policy.get("roles", {})
    return {user for user, role in policy.get("users", {}).items()
            if roles.get(role, {}).get("can_approve") is True}
