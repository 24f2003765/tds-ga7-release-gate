from main import evaluate


def _base(**overrides):
    payload = {
        "target": "preview",
        "event": "pull_request",
        "ref": "refs/heads/feature",
        "workflow": {
            "trigger": "pull_request",
            "permissions": {
                "contents": "read",
                "packages": "write",
                "id-token": "none",
            },
            "testsPassed": True,
            "matrixComplete": True,
            "failFast": False,
            "actions": [
                {"owner": "actions", "name": "checkout", "ref": "v4"},
                {
                    "owner": "docker",
                    "name": "setup-buildx-action",
                    "ref": "a1b2c3d4e5f6789012345678901234567890abcd",
                },
            ],
        },
        "image": {
            "multiStage": True,
            "runsAsRoot": False,
            "secretMode": "buildkit",
            "criticalVulnerabilities": 0,
            "digestPinned": True,
        },
    }
    for key, value in overrides.items():
        if key in ("workflow", "image") and isinstance(value, dict):
            payload[key] = {**payload[key], **value}
        else:
            payload[key] = value
    return payload


def test_safe_preview_promotes():
    result = evaluate(_base())
    assert result == {"decision": "promote", "violations": []}


def test_safe_production_promotes():
    result = evaluate(
        _base(
            target="production",
            event="push",
            ref="refs/heads/main",
            workflow={
                "trigger": "push",
                "environmentApproval": True,
            },
        )
    )
    assert result["decision"] == "promote"
    assert result["violations"] == []


def test_excess_permission():
    result = evaluate(
        _base(workflow={"permissions": {"contents": "read", "packages": "write", "id-token": "write"}})
    )
    assert "EXCESS_PERMISSION" in result["violations"]
    assert result["decision"] == "block"


def test_extra_permission_scope():
    result = evaluate(
        _base(
            workflow={
                "permissions": {
                    "contents": "read",
                    "packages": "write",
                    "id-token": "none",
                    "pull-requests": "write",
                }
            }
        )
    )
    assert "EXCESS_PERMISSION" in result["violations"]


def test_unsafe_pr_trigger():
    result = evaluate(_base(workflow={"trigger": "pull_request_target"}))
    assert "UNSAFE_PR_TRIGGER" in result["violations"]


def test_tests_incomplete():
    result = evaluate(_base(workflow={"testsPassed": False, "failFast": True}))
    assert "TESTS_INCOMPLETE" in result["violations"]


def test_mutable_third_party_action():
    result = evaluate(
        _base(
            workflow={
                "actions": [
                    {"owner": "actions", "name": "checkout", "ref": "v4"},
                    {"owner": "docker", "name": "login-action", "ref": "v3"},
                ]
            }
        )
    )
    assert "MUTABLE_ACTION" in result["violations"]


def test_image_hardening_failures():
    result = evaluate(
        _base(
            image={
                "multiStage": False,
                "runsAsRoot": True,
                "secretMode": "arg",
                "criticalVulnerabilities": 2,
                "digestPinned": False,
            }
        )
    )
    for code in (
        "SINGLE_STAGE_IMAGE",
        "ROOT_RUNTIME",
        "SECRET_IN_LAYER",
        "CRITICAL_CVE",
        "UNPINNED_IMAGE",
    ):
        assert code in result["violations"]


def test_production_ref_and_approval():
    result = evaluate(
        _base(
            target="production",
            event="pull_request",
            ref="refs/heads/feature",
            workflow={"trigger": "pull_request"},
        )
    )
    assert "INVALID_PRODUCTION_REF" in result["violations"]
    assert "APPROVAL_REQUIRED" in result["violations"]


def test_secret_mode_none_ok():
    result = evaluate(_base(image={"secretMode": "none"}))
    assert result["decision"] == "promote"
