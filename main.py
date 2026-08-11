"""Deterministic release-gate policy for container image promotion."""

from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

EMAIL = "24f2003765@ds.study.iitm.ac.in"
SHA40 = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_PERMISSIONS = {
    "contents": "read",
    "packages": "write",
    "id-token": "none",
}

app = FastAPI(title="TDS GA7 Release Gate", docs_url="/")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def evaluate(payload: dict[str, Any]) -> dict[str, Any]:
    violations: list[str] = []

    target = payload.get("target")
    event = payload.get("event")
    ref = payload.get("ref")
    workflow = payload.get("workflow") or {}
    image = payload.get("image") or {}

    permissions = workflow.get("permissions")
    if permissions != REQUIRED_PERMISSIONS:
        violations.append("EXCESS_PERMISSION")

    trigger = workflow.get("trigger")
    if trigger == "pull_request_target" or (
        event == "pull_request" and trigger != "pull_request"
    ):
        violations.append("UNSAFE_PR_TRIGGER")

    if (
        workflow.get("testsPassed") is not True
        or workflow.get("matrixComplete") is not True
        or workflow.get("failFast") is not False
    ):
        violations.append("TESTS_INCOMPLETE")

    for action in workflow.get("actions") or []:
        owner = action.get("owner")
        action_ref = action.get("ref") or ""
        if owner == "actions":
            continue
        if not isinstance(action_ref, str) or not SHA40.fullmatch(action_ref):
            violations.append("MUTABLE_ACTION")
            break

    if image.get("multiStage") is not True:
        violations.append("SINGLE_STAGE_IMAGE")

    if image.get("runsAsRoot") is not False:
        violations.append("ROOT_RUNTIME")

    if image.get("secretMode") not in ("none", "buildkit"):
        violations.append("SECRET_IN_LAYER")

    if image.get("criticalVulnerabilities") != 0:
        violations.append("CRITICAL_CVE")

    if image.get("digestPinned") is not True:
        violations.append("UNPINNED_IMAGE")

    if target == "production":
        if event != "push" or ref != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")
        if workflow.get("environmentApproval") is not True:
            violations.append("APPROVAL_REQUIRED")

    decision = "promote" if not violations else "block"
    return {"decision": decision, "violations": violations}


@app.get("/")
def root():
    return {"service": "release-gate", "email": EMAIL, "endpoint": "POST /release-gate"}


@app.post("/release-gate")
def release_gate(payload: dict[str, Any]):
    return evaluate(payload)
