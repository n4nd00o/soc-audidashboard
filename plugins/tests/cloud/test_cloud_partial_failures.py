"""A failure in one region, bucket or account never hides what the others showed."""

import base64
from collections.abc import Callable

import pytest
from cloud_harness import (
    PROJECT,
    CloudStub,
    FakeServer,
    PluginRun,
    Reply,
    aws_payload,
    azure_payload,
    denied_xml,
    fixture,
    gcp_payload,
    ok,
    run_cloud_plugin,
)

BROKEN = Reply(501, b"broken")  # 501 is not retried, so the tests stay fast
AUTH_FAILURE = Reply(
    401, b"<Response><Errors><Error><Code>AuthFailure</Code></Error></Errors></Response>"
)
IAM = "iam.googleapis.com"
ACCOUNTS = f"/v1/projects/{PROJECT}/serviceAccounts"
DEPLOY = "deploy@audit-project.iam.gserviceaccount.com"
CLEAN = "clean@audit-project.iam.gserviceaccount.com"


def run(plugin: str, server: FakeServer, payload: dict) -> PluginRun:
    result = run_cloud_plugin(plugin, server, payload)
    assert result.returncode == 0, result.stderr
    return result


@pytest.mark.parametrize("failure", [BROKEN, AUTH_FAILURE, denied_xml(ec2=True)])
def test_a_failing_region_keeps_the_findings_of_the_other(
    fixture_mode: FakeServer, failure: Reply
) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(failure, host="ec2.eu-west-1")
    stub.on(ok("aws/ec2_sgs_weak_page2.xml"), host="ec2.us-east-1")
    result = run("aws-security-groups-open", fixture_mode, aws_payload(("eu-west-1", "us-east-1")))
    assert "SG-PARTIAL-CHECK" in result.ids and len(result.ids) > 1
    assert "eu-west-1" in result.by_id("SG-PARTIAL-CHECK")[0].evidence


def test_a_pagination_loop_keeps_the_groups_already_read(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("aws/ec2_sgs_weak_page1.xml"), action="DescribeSecurityGroups")
    result = run("aws-security-groups-open", fixture_mode, aws_payload())
    assert "SG-OPEN-PORT-22" in result.ids
    assert "resultado grande demais" in result.by_id("SG-PARTIAL-CHECK")[0].title


def test_rds_failure_keeps_the_ebs_finding(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/ec2_ebs_default_off.xml"), action="GetEbsEncryptionByDefault")
    stub.on(BROKEN, action="DescribeDBInstances")
    result = run("aws-ebs-rds-encryption", fixture_mode, aws_payload())
    assert set(result.ids) == {"EBS-DEFAULT-ENCRYPTION-OFF", "ENCRYPTION-PARTIAL-CHECK"}


def _bucket_listing(*names: str) -> Reply:
    items = "".join(f"<Bucket><Name>{name}</Name></Bucket>" for name in names)
    return Reply(
        200, f"<ListAllMyBucketsResult><Buckets>{items}</Buckets></ListAllMyBucketsResult>".encode()
    )


def test_a_broken_bucket_keeps_the_others_and_a_deleted_one_is_ignored(
    fixture_mode: FakeServer,
) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(_bucket_listing("broken", "deleted", "weak"), path="/", host="s3")
    stub.on(BROKEN, path="/broken")
    stub.on(Reply(404, b"<Error><Code>NoSuchBucket</Code></Error>"), path="/deleted")
    stub.on(ok("aws/s3_pab_full.xml"), path="/weak", query={"publicAccessBlock": ""})
    stub.on(ok("aws/s3_policy_status_public.xml"), path="/weak", query={"policyStatus": ""})
    stub.on(ok("aws/s3_acl_private.xml"), path="/weak", query={"acl": ""})
    result = run("aws-s3-public-buckets", fixture_mode, aws_payload())
    assert [f.item_key for f in result.by_id("S3-POLICY-PUBLIC")] == ["weak"]
    partials = result.by_id("S3-PARTIAL-CHECK")
    assert len(partials) == 3  # one per action, not per bucket
    assert all("broken" in f.evidence and "deleted" not in f.evidence for f in partials)


def test_root_account_survives_a_broken_credential_report(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(BROKEN, action="GenerateCredentialReport")
    stub.on(ok("aws/iam_account_summary_no_mfa.xml"), action="GetAccountSummary")
    result = run("aws-root-account", fixture_mode, aws_payload())
    assert set(result.ids) == {"ROOT-PARTIAL-CHECK", "ROOT-NO-MFA"}


def _report(csv_text: bytes) -> Reply:
    content = base64.b64encode(csv_text).decode()
    return Reply(200, f"<R><Content>{content}</Content></R>".encode())


def test_iam_skips_a_damaged_row_and_says_so(fixture_mode: FakeServer) -> None:
    lines = fixture("aws/credential_report_weak.csv").splitlines()
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/iam_generate_report.xml"), action="GenerateCredentialReport")
    stub.on(_report(b"\n".join([*lines, b"carol,arn"])), action="GetCredentialReport")
    result = run("aws-iam-mfa-and-keys", fixture_mode, aws_payload())
    assert "IAM-CONSOLE-USER-NO-MFA" in result.ids and "carol" not in result.stdout
    assert len(result.by_id("IAM-PARTIAL-CHECK")) == 1


@pytest.mark.parametrize("plugin", ["aws-iam-mfa-and-keys", "aws-root-account"])
def test_an_unreadable_report_is_partial(fixture_mode: FakeServer, plugin: str) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/iam_generate_report.xml"), action="GenerateCredentialReport")
    stub.on(Reply(200, b"<R><Content>%%%</Content></R>"), action="GetCredentialReport")
    stub.on(ok("aws/iam_account_summary_mfa.xml"), action="GetAccountSummary")
    result = run(plugin, fixture_mode, aws_payload())
    assert len(result.ids) == 1 and result.ids[0].endswith("-PARTIAL-CHECK")


def test_gcs_broken_bucket_keeps_the_others(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    listing = b'{"items":[{"name":"broken"},null,{"name":"deleted"},{"name":"weak"}]}'
    stub.on(Reply(200, listing), path="/storage/v1/b")
    stub.on(BROKEN, path="/storage/v1/b/broken/iam")
    stub.on(Reply(404, b"{}"), path="/storage/v1/b/deleted/iam")
    stub.on(ok("gcp/bucket_iam_public.json"), path="/storage/v1/b/weak/iam")
    result = run("gcp-buckets-public", fixture_mode, gcp_payload())
    assert result.by_id("GCS-BUCKET-PUBLIC")
    (partial,) = result.by_id("GCS-PARTIAL-CHECK")
    assert "broken" in partial.evidence and "deleted" not in partial.evidence


def test_one_service_account_failure_keeps_the_others(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    listing = f'{{"accounts":[{{"email":"{CLEAN}"}},{{"email":"{DEPLOY}"}}]}}'.encode()
    stub.on(Reply(200, listing), host=IAM, path=ACCOUNTS)
    stub.on(BROKEN, host=IAM, path=f"{ACCOUNTS}/{CLEAN}/keys")
    stub.on(ok("gcp/sa_keys_old.json"), host=IAM, path=f"{ACCOUNTS}/{DEPLOY}/keys")
    stub.on(ok("gcp/project_policy_hardened.json"), method="POST")
    result = run("gcp-service-account-keys", fixture_mode, gcp_payload())
    assert set(result.ids) == {"SA-KEY-OLD", "SA-USER-MANAGED-KEY", "SA-PARTIAL-CHECK"}


@pytest.mark.parametrize(
    ("plugin", "payload"),
    [
        ("azure-nsg-open", azure_payload),
        ("azure-storage-public", azure_payload),
        ("azure-defender-plans", azure_payload),
        ("azure-users-without-mfa", lambda: azure_payload(graph=True)),
        ("gcp-firewall-open", gcp_payload),
        ("aws-cloudtrail", aws_payload),
    ],
)
def test_a_provider_error_is_reported_as_partial(
    fixture_mode: FakeServer, plugin: str, payload: Callable[[], dict]
) -> None:
    CloudStub(fixture_mode).on(BROKEN)
    result = run(plugin, fixture_mode, payload())
    assert len(result.ids) == 1 and result.ids[0].endswith("-PARTIAL-CHECK")


@pytest.mark.parametrize(
    ("plugin", "payload"),
    [("azure-nsg-open", azure_payload()), ("gcp-firewall-open", gcp_payload())],
)
def test_a_rejected_token_fails_the_run(
    fixture_mode: FakeServer, plugin: str, payload: dict
) -> None:
    CloudStub(fixture_mode).on(Reply(401, b"{}"))
    assert run_cloud_plugin(plugin, fixture_mode, payload).returncode == 1
