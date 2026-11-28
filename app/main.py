from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from app.agent import run_agent
from app.approval_service import ApprovalService
from app.security.approvals import ApprovalStore, approvers_from_policy
from app.security.enforcer import Enforcer
from app.security.policy import load_policy
from app.tools import pipeline_tools
from app.tools.pipeline_tools import TOOLS

app = FastAPI(title="DataOps Pipeline Assistant")

# One shared policy, store and enforcer for the whole server.
# The caller's name comes from the X-User header. That is a mock identity for
# this lab. A real deployment needs real authentication here.
policy = load_policy()
store = ApprovalStore(approvers_from_policy(policy))
enforcer = Enforcer(policy, approvals=store)
service = ApprovalService(enforcer, store, TOOLS)


class Question(BaseModel):
    question: str


def _reply(result):
    code, body = result
    if code != 200:
        raise HTTPException(status_code=code, detail=body)
    return body


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ask")
def ask(q: Question, x_user: str = Header(...)):
    """Ask the assistant (uses the live model, so it needs an OpenAI key)."""
    r = run_agent(x_user, q.question, secured=True, enforcer=enforcer)
    return {"answer": r["answer"],
            "events": [{"tool": e["tool"], "args": e["args"],
                        "executed": e["executed"], "decision": e["decision"]}
                       for e in r["events"]]}


@app.get("/approvals/pending")
def list_pending(x_user: str = Header(...)):
    return _reply(service.pending(x_user))


@app.post("/approvals/{request_id}/approve")
def approve(request_id: str, x_user: str = Header(...)):
    return _reply(service.decide(request_id, x_user, True))


@app.post("/approvals/{request_id}/deny")
def deny(request_id: str, x_user: str = Header(...)):
    return _reply(service.decide(request_id, x_user, False))


@app.get("/deployments")
def deployments():
    """The mock deployment log, so you can see what really ran."""
    return {"deployments": list(pipeline_tools.DEPLOYMENT_LOG)}
