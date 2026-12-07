"""Correct and private results: fewer false alarms, nothing missed, no personal e-mail."""

import json
from typing import Any

import pytest
from audidash_core.sanitizer import sanitize_finding
from cloud_harness import (
    PROJECT,
    CloudStub,
    FakeServer,
    PluginRun,
    Reply,
    aws_payload,
    azure_payload,
    gcp_payload,
    ok,
    run_cloud_plugin,
)

TRAIL = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."


def body(value: Any) -> Reply:
    return Reply(200, json.dumps(value).encode())


def run(plugin: str, server: FakeServer, payload: dict) -> PluginRun:
    result = run_cloud_plugin(plugin, server, payload)
    assert result.returncode == 0, result.stderr
    return result


@pytest.mark.parametrize(
    ("user", "shown", "key"),
    [
        ({"id": "u1", "userPrincipalName": "joao@example.test"}, "j***@example.test", "u1"),
        ({"id": "u1", "userPrincipalName": "joão@exãmple.test"}, "j***@exãmple.test", "u1"),
        ({"userPrincipalName": "ana@example.test"}, "a***@example.test", "a***@example.test"),
        ({"id": "u1"}, "u1", "u1"),
    ],
)
def test_the_user_is_masked_but_still_recognisable(
    fixture_mode: FakeServer, user: dict[str, str], shown: str, key: str
) -> None:
    CloudStub(fixture_mode).on(body({"value": [{**user, "isMfaRegistered": False}, None]}))
    result = run("azure-users-without-mfa", fixture_mode, azure_payload(graph=True))
    (finding,) = result.by_id("ENTRA-USER-NO-MFA")
    assert "joao" not in result.stdout and "ana@" not in result.stdout
    assert finding.title.endswith(f": {shown}") and finding.item_key == key
    assert sanitize_finding(finding).title == finding.title


def test_unset_storage_options_count_as_the_weak_default(fixture_mode: FakeServer) -> None:
    account = {"id": "/a", "name": "old", "properties": {"supportsHttpsTrafficOnly": True}}
    CloudStub(fixture_mode).on(body({"value": [account]}))
    result = run("azure-storage-public", fixture_mode, azure_payload())
    severities = {f.id: f.severity for f in result.output.findings}  # type: ignore[union-attr]
    assert severities == {"STORAGE-PUBLIC-BLOB-ACCESS": "medium", "STORAGE-WEAK-TLS": "medium"}


def test_defender_ignores_the_optional_posture_plan(fixture_mode: FakeServer) -> None:
    plans = [
        {"name": name, "properties": {"pricingTier": "Free"}} for name in ("CloudPosture", "Dns")
    ]
    CloudStub(fixture_mode).on(body({"value": plans}))
    result = run("azure-defender-plans", fixture_mode, azure_payload())
    assert [f.item_key for f in result.by_id("DEFENDER-PLAN-FREE")] == ["Dns"]


def test_disabled_and_expired_keys_are_ignored(fixture_mode: FakeServer) -> None:
    account = f"app@{PROJECT}.iam.gserviceaccount.com"
    old = {"validAfterTime": "2020-01-15T10:00:00Z"}
    keys = [
        {**old, "name": "k/disabled", "disabled": True},
        {**old, "name": "k/expired", "validBeforeTime": "2021-01-15T10:00:00Z"},
        {**old, "name": "k/live", "validBeforeTime": "9999-12-31T23:59:59Z"},
    ]
    stub = CloudStub(fixture_mode)
    base = f"/v1/projects/{PROJECT}/serviceAccounts"
    stub.on(body({"accounts": [{"email": account}]}), path=base)
    stub.on(body({"keys": keys}), path=f"{base}/{account}/keys")
    stub.on(body({"bindings": []}), method="POST")
    result = run("gcp-service-account-keys", fixture_mode, gcp_payload())
    assert [f.item_key for f in result.by_id("SA-KEY-OLD")] == [f"{account}:live"]
    (summary,) = result.by_id("SA-USER-MANAGED-KEY")
    assert "user_managed_keys=1" in summary.evidence
    assert "app" in sanitize_finding(summary).title


def test_a_security_group_lists_every_open_source_once(fixture_mode: FakeServer) -> None:
    def rule(ranges: str) -> str:
        return (
            "<item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort>"
            f"{ranges}</item>"
        )

    v4 = rule("<ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges>")
    v6 = rule("<ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges>")
    xml = (
        "<R><securityGroupInfo><item><groupId>sg-1</groupId>"
        f"<ipPermissions>{v4}{v6}{v4}</ipPermissions></item></securityGroupInfo></R>"
    )
    CloudStub(fixture_mode).on(Reply(200, xml.encode()))
    result = run("aws-security-groups-open", fixture_mode, aws_payload())
    (finding,) = result.by_id("SG-OPEN-PORT-22")
    assert finding.evidence.endswith("source=0.0.0.0/0,::/0")


def test_a_trail_without_an_arn_is_still_a_trail(fixture_mode: FakeServer) -> None:
    trail = {
        "Name": "main",
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
        "KmsKeyId": "k",
    }
    stub = CloudStub(fixture_mode)
    stub.on(body({"trailList": [trail, None]}), target=TRAIL + "DescribeTrails")
    stub.on(ok("aws/cloudtrail_status_logging.json"), target=TRAIL + "GetTrailStatus")
    assert run("aws-cloudtrail", fixture_mode, aws_payload()).ids == []


@pytest.mark.parametrize(
    ("plugin", "payload", "listing"),
    [
        ("azure-nsg-open", azure_payload(), {"value": [None, {"properties": "x"}]}),
        ("azure-storage-public", azure_payload(), {"value": ["x"]}),
        ("azure-defender-plans", azure_payload(), {"value": [1, {"properties": []}]}),
        ("gcp-firewall-open", gcp_payload(), {"items": [None, {"allowed": "x"}]}),
    ],
)
def test_malformed_items_do_not_stop_the_audit(
    fixture_mode: FakeServer, plugin: str, payload: dict, listing: dict[str, Any]
) -> None:
    CloudStub(fixture_mode).on(body(listing))
    assert run(plugin, fixture_mode, payload).ids == []
