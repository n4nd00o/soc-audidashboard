"""The six AWS plugins against recorded XML/JSON served over the SDK's TLS fixture server."""

import pytest
from cloud_harness import (
    CloudStub,
    FakeServer,
    PluginRun,
    Reply,
    aws_payload,
    credential_report,
    denied_json,
    denied_xml,
    ok,
    run_cloud_plugin,
)

WRITE_PREFIXES = (
    "Put",
    "Create",
    "Delete",
    "Update",
    "Attach",
    "Modify",
    "Run",
    "Start",
    "Stop",
    "Terminate",
)
CLOUDTRAIL = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
SECRETS = ("test-secret-key-value", "test-session-token")


def execute(plugin: str, server: FakeServer, payload: dict | None = None) -> PluginRun:
    result = run_cloud_plugin(plugin, server, payload or aws_payload())
    assert result.returncode == 0, result.stderr
    assert result.output is not None
    assert not any(secret in result.stdout + result.stderr for secret in SECRETS)
    return result


def assert_read_only(stub: CloudStub) -> None:
    for action in stub.actions():
        assert not action.startswith(WRITE_PREFIXES), action
    assert {seen.method for seen in stub.requests} <= {"GET", "POST"}


def ids_of(result: PluginRun) -> set[str]:
    return set(result.ids)


# ---- aws-s3-public-buckets ----------------------------------------------------------------


def s3_stub(fixture_mode: FakeServer, listing: str) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(ok(listing), method="GET", path="/", host="s3")
    # the weak bucket: no PAB, public policy, AllUsers ACL
    stub.on(
        Reply(404, ok("aws/s3_pab_missing.xml").body),
        path="/weak-public-bucket",
        query={"publicAccessBlock": ""},
    )
    stub.on(
        ok("aws/s3_policy_status_public.xml"),
        path="/weak-public-bucket",
        query={"policyStatus": ""},
    )
    stub.on(ok("aws/s3_acl_public.xml"), path="/weak-public-bucket", query={"acl": ""})
    # the hardened bucket
    stub.on(ok("aws/s3_pab_full.xml"), path="/hardened-bucket", query={"publicAccessBlock": ""})
    stub.on(
        Reply(404, ok("aws/s3_policy_status_missing.xml").body),
        path="/hardened-bucket",
        query={"policyStatus": ""},
    )
    stub.on(ok("aws/s3_acl_private.xml"), path="/hardened-bucket", query={"acl": ""})
    return stub


def test_s3_public_buckets_reports_the_weak_bucket_only(fixture_mode: FakeServer) -> None:
    stub = s3_stub(fixture_mode, "aws/s3_list_buckets.xml")
    result = execute("aws-s3-public-buckets", fixture_mode)
    assert ids_of(result) == {
        "S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE",
        "S3-POLICY-PUBLIC",
        "S3-ACL-PUBLIC",
    }
    assert all("weak-public-bucket" in f.evidence for f in result.output.findings)  # type: ignore[union-attr]
    assert any("S3 Control" in w for w in result.output.warnings)  # type: ignore[union-attr]
    assert_read_only(stub)
    assert {seen.method for seen in stub.requests} == {"GET"}


def test_s3_public_buckets_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    s3_stub(fixture_mode, "aws/s3_list_buckets_hardened.xml")
    result = execute("aws-s3-public-buckets", fixture_mode)
    assert result.ids == []


def test_s3_public_buckets_partial_when_listing_is_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(denied_xml(), host="s3")
    result = execute("aws-s3-public-buckets", fixture_mode)
    assert result.ids == ["S3-PARTIAL-CHECK"]
    finding = result.output.findings[0]  # type: ignore[union-attr]
    assert finding.severity == "info"
    assert "permissão negada: s3:ListAllMyBuckets" in finding.title


def test_s3_public_buckets_partial_for_one_denied_subresource(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/s3_list_buckets_hardened.xml"), path="/", host="s3")
    stub.on(denied_xml(), path="/hardened-bucket", query={"acl": ""})
    stub.on(ok("aws/s3_pab_full.xml"), path="/hardened-bucket", query={"publicAccessBlock": ""})
    stub.on(
        ok("aws/s3_policy_status_private.xml"), path="/hardened-bucket", query={"policyStatus": ""}
    )
    result = execute("aws-s3-public-buckets", fixture_mode)
    assert result.ids == ["S3-PARTIAL-CHECK"]
    assert "s3:GetBucketAcl" in result.output.findings[0].title  # type: ignore[union-attr]


# ---- aws-iam-mfa-and-keys -----------------------------------------------------------------


def iam_stub(fixture_mode: FakeServer, report_name: str) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/iam_generate_report.xml"), action="GenerateCredentialReport")
    stub.on(credential_report(report_name), action="GetCredentialReport")
    return stub


def test_iam_reports_users_without_mfa_and_stale_keys(fixture_mode: FakeServer) -> None:
    stub = iam_stub(fixture_mode, "aws/credential_report_weak.csv")
    result = execute("aws-iam-mfa-and-keys", fixture_mode)
    assert ids_of(result) == {
        "IAM-CONSOLE-USER-NO-MFA",
        "IAM-PASSWORD-UNUSED",
        "IAM-ACCESS-KEY-OLD-1",
        "IAM-ACCESS-KEY-UNUSED-1",
        "IAM-MULTIPLE-ACTIVE-KEYS",
    }
    assert {f.item_key for f in result.output.findings} == {"alice", "bob"}  # type: ignore[union-attr]
    assert "<root_account>" not in result.stdout
    assert_read_only(stub)


def test_iam_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    iam_stub(fixture_mode, "aws/credential_report_hardened.csv")
    assert execute("aws-iam-mfa-and-keys", fixture_mode).ids == []


def test_iam_waits_for_a_report_that_is_still_being_generated(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/iam_generate_report.xml"), action="GenerateCredentialReport")
    stub.on(
        [
            Reply(404, ok("aws/iam_report_in_progress.xml").body),
            credential_report("aws/credential_report_hardened.csv"),
        ],
        action="GetCredentialReport",
    )
    result = execute("aws-iam-mfa-and-keys", fixture_mode)
    assert result.ids == []
    assert stub.actions().count("GetCredentialReport") == 2


def test_iam_partial_when_the_report_is_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(denied_xml(), host="iam")
    result = execute("aws-iam-mfa-and-keys", fixture_mode)
    assert result.ids == ["IAM-PARTIAL-CHECK"]
    assert "permissão negada" in result.output.findings[0].title  # type: ignore[union-attr]


# ---- aws-root-account ---------------------------------------------------------------------


def root_stub(fixture_mode: FakeServer, report_name: str, summary: str) -> CloudStub:
    stub = iam_stub(fixture_mode, report_name)
    stub.on(ok(summary), action="GetAccountSummary")
    return stub


def test_root_account_reports_missing_mfa_keys_and_recent_use(fixture_mode: FakeServer) -> None:
    stub = root_stub(
        fixture_mode, "aws/credential_report_weak.csv", "aws/iam_account_summary_no_mfa.xml"
    )
    result = execute("aws-root-account", fixture_mode)
    assert ids_of(result) == {"ROOT-NO-MFA", "ROOT-ACCESS-KEY-PRESENT", "ROOT-RECENTLY-USED"}
    assert_read_only(stub)


def test_root_account_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    root_stub(fixture_mode, "aws/credential_report_hardened.csv", "aws/iam_account_summary_mfa.xml")
    assert execute("aws-root-account", fixture_mode).ids == []


def test_root_account_summary_alone_flags_missing_mfa(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(denied_xml(), action="GenerateCredentialReport")
    stub.on(ok("aws/iam_account_summary_no_mfa.xml"), action="GetAccountSummary")
    result = execute("aws-root-account", fixture_mode)
    assert ids_of(result) == {"ROOT-PARTIAL-CHECK", "ROOT-NO-MFA"}


def test_root_account_partial_when_everything_is_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(denied_xml(), host="iam")
    result = execute("aws-root-account", fixture_mode)
    assert result.ids == ["ROOT-PARTIAL-CHECK", "ROOT-PARTIAL-CHECK"]


# ---- aws-security-groups-open -------------------------------------------------------------


def test_security_groups_open_follows_pages_and_flags_admin_ports(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(
        [ok("aws/ec2_sgs_weak_page1.xml"), ok("aws/ec2_sgs_weak_page2.xml")],
        host="ec2",
        action="DescribeSecurityGroups",
    )
    result = execute("aws-security-groups-open", fixture_mode)
    assert ids_of(result) == {
        "SG-OPEN-PORT-22",
        "SG-OPEN-PORT-3389",
        "SG-OPEN-ALL-PORTS",
        "SG-OPEN-PORT-3306",
    }
    by_group = {f.item_key: f.severity for f in result.output.findings}  # type: ignore[union-attr]
    assert by_group["us-east-1:sg-ssh"] == "high"
    assert by_group["us-east-1:sg-db"] == "medium"
    assert any("::/0" in f.evidence for f in result.output.findings)  # type: ignore[union-attr]
    assert len(stub.requests) == 2  # the second call carried the NextToken
    assert "NextToken=page2" in stub.requests[1].body.decode()
    assert_read_only(stub)


def test_security_groups_open_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("aws/ec2_sgs_hardened.xml"), action="DescribeSecurityGroups")
    assert execute("aws-security-groups-open", fixture_mode).ids == []


def test_security_groups_open_audits_each_region_and_reports_a_denied_one(
    fixture_mode: FakeServer,
) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(denied_xml(ec2=True), host="ec2.eu-west-1")
    stub.on(ok("aws/ec2_sgs_hardened.xml"), host="ec2.us-east-1")
    result = execute(
        "aws-security-groups-open", fixture_mode, aws_payload(("us-east-1", "eu-west-1"))
    )
    assert result.ids == ["SG-PARTIAL-CHECK"]
    assert "not_verified=eu-west-1" in result.output.findings[0].evidence  # type: ignore[union-attr]


# ---- aws-cloudtrail -----------------------------------------------------------------------


def trail_stub(fixture_mode: FakeServer, trails: str, status: str) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(ok(trails), target=CLOUDTRAIL + "DescribeTrails")
    stub.on(ok(status), target=CLOUDTRAIL + "GetTrailStatus")
    return stub


def test_cloudtrail_reports_a_single_region_unvalidated_unencrypted_trail(
    fixture_mode: FakeServer,
) -> None:
    stub = trail_stub(
        fixture_mode, "aws/cloudtrail_weak.json", "aws/cloudtrail_status_logging.json"
    )
    result = execute("aws-cloudtrail", fixture_mode)
    assert ids_of(result) == {
        "CLOUDTRAIL-NO-LOG-VALIDATION",
        "CLOUDTRAIL-NO-KMS",
        "CLOUDTRAIL-NO-MULTIREGION",
    }
    assert_read_only(stub)


def test_cloudtrail_reports_a_stopped_trail(fixture_mode: FakeServer) -> None:
    trail_stub(fixture_mode, "aws/cloudtrail_hardened.json", "aws/cloudtrail_status_stopped.json")
    result = execute("aws-cloudtrail", fixture_mode)
    assert ids_of(result) == {"CLOUDTRAIL-NOT-LOGGING", "CLOUDTRAIL-NO-MULTIREGION"}


def test_cloudtrail_reports_a_missing_trail(fixture_mode: FakeServer) -> None:
    trail_stub(fixture_mode, "aws/cloudtrail_empty.json", "aws/cloudtrail_status_logging.json")
    assert execute("aws-cloudtrail", fixture_mode).ids == ["CLOUDTRAIL-NO-TRAIL"]


def test_cloudtrail_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    trail_stub(fixture_mode, "aws/cloudtrail_hardened.json", "aws/cloudtrail_status_logging.json")
    assert execute("aws-cloudtrail", fixture_mode).ids == []


def test_cloudtrail_partial_when_describe_is_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(denied_json(aws=True), host="cloudtrail")
    result = execute("aws-cloudtrail", fixture_mode)
    assert result.ids == ["CLOUDTRAIL-PARTIAL-CHECK"]
    assert "cloudtrail:DescribeTrails" in result.output.findings[0].title  # type: ignore[union-attr]


def test_cloudtrail_status_denied_is_partial_and_not_a_false_alarm(
    fixture_mode: FakeServer,
) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("aws/cloudtrail_hardened.json"), target=CLOUDTRAIL + "DescribeTrails")
    stub.on(denied_json(aws=True), target=CLOUDTRAIL + "GetTrailStatus")
    result = execute("aws-cloudtrail", fixture_mode)
    assert result.ids == ["CLOUDTRAIL-PARTIAL-CHECK"]


# ---- aws-ebs-rds-encryption ---------------------------------------------------------------


def encryption_stub(fixture_mode: FakeServer, ebs: str, rds: str | list[str]) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(ok(ebs), action="GetEbsEncryptionByDefault")
    pages = [ok(name) for name in ([rds] if isinstance(rds, str) else rds)]
    stub.on(pages, action="DescribeDBInstances")
    return stub


def test_ebs_rds_reports_unencrypted_storage_across_rds_pages(fixture_mode: FakeServer) -> None:
    stub = encryption_stub(
        fixture_mode,
        "aws/ec2_ebs_default_off.xml",
        ["aws/rds_weak_page1.xml", "aws/rds_weak_page2.xml"],
    )
    result = execute("aws-ebs-rds-encryption", fixture_mode)
    assert ids_of(result) == {"EBS-DEFAULT-ENCRYPTION-OFF", "RDS-STORAGE-NOT-ENCRYPTED"}
    rds = [f.item_key for f in result.output.findings if f.id.startswith("RDS")]  # type: ignore[union-attr]
    assert sorted(rds) == ["us-east-1:db-clear", "us-east-1:db-clear-2"]
    assert_read_only(stub)


def test_ebs_rds_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    encryption_stub(fixture_mode, "aws/ec2_ebs_default_on.xml", "aws/rds_hardened.xml")
    assert execute("aws-ebs-rds-encryption", fixture_mode).ids == []


def test_ebs_rds_partial_per_denied_service(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(denied_xml(ec2=True), host="ec2")
    stub.on(denied_xml(), host="rds")
    result = execute("aws-ebs-rds-encryption", fixture_mode)
    assert result.ids == ["ENCRYPTION-PARTIAL-CHECK", "ENCRYPTION-PARTIAL-CHECK"]
    titles = " ".join(f.title for f in result.output.findings)  # type: ignore[union-attr]
    assert "ec2:GetEbsEncryptionByDefault" in titles
    assert "rds:DescribeDBInstances" in titles


# ---- credentials --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "plugin",
    [
        "aws-s3-public-buckets",
        "aws-iam-mfa-and-keys",
        "aws-root-account",
        "aws-security-groups-open",
        "aws-cloudtrail",
        "aws-ebs-rds-encryption",
    ],
)
def test_aws_plugins_fail_without_the_session_credential(
    plugin: str, fixture_mode: FakeServer
) -> None:
    payload = aws_payload()
    payload["credentials"] = {}
    result = run_cloud_plugin(plugin, fixture_mode, payload)
    assert result.returncode == 1
    assert "aws_session" in result.stderr
    assert "Traceback" not in result.stderr
