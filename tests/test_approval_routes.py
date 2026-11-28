"""The HTTP layer, called as plain functions (no web server needed)."""

import pytest
from fastapi import HTTPException

from app import main
from app.tools import pipeline_tools

ARGS = {"pipeline": "analytics-load", "environment": "prod"}


def hold():
    main.enforcer.check_tool_call("carol", "trigger_deployment", ARGS)
    return [p["id"] for p in main.store.pending() if p["args"] == ARGS][0]


def test_health():
    assert main.health() == {"status": "ok"}


def test_approver_releases_the_action():
    pipeline_tools.DEPLOYMENT_LOG.clear()
    rid = hold()
    body = main.approve(rid, x_user="dana")
    assert body["executed"] is True
    assert main.deployments() == {"deployments": [{"pipeline": "analytics-load", "environment": "prod"}]}


def test_non_approver_gets_403_and_nothing_runs():
    pipeline_tools.DEPLOYMENT_LOG.clear()
    rid = hold()
    with pytest.raises(HTTPException) as err:
        main.approve(rid, x_user="carol")
    assert err.value.status_code == 403
    with pytest.raises(HTTPException) as err:
        main.list_pending(x_user="alice")
    assert err.value.status_code == 403
    assert list(pipeline_tools.DEPLOYMENT_LOG) == []
    main.deny(rid, x_user="dana")            # tidy up the shared server state
