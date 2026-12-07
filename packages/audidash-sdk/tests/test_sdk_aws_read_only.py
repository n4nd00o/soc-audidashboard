"""The AWS helpers refuse every call that is not a read, before anything is sent."""

import pytest
from audidash_sdk.aws import AwsClient, AwsSession, aws_query
from tls_fixture import FakeServer, Reply, fixture_mode, tls_server  # noqa: F401

SESSION = AwsSession("AKIDTEST", "SECRETKEYVALUE", "TOKENVALUE123", ("us-east-1",))
TRAIL = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
WRITES = [
    "CreateAccessKey",
    "DeleteTrail",
    "PutBucketPolicy",
    "RunInstances",
    "AssumeRole",
    "GenerateDataKey",
    "Getaway",
    "getUser",
    "Get",
    "GetUser\n",
    "GetUser&Action=DeleteUser",
    "DeleteUser.GetUser;x",
    "",
]


@pytest.mark.parametrize("action", WRITES)
def test_query_calls_refuse_anything_but_a_read(fixture_mode: FakeServer, action: str) -> None:
    client = AwsClient(SESSION)
    with pytest.raises(ValueError, match="read-only"):
        client.query_api("iam", "us-east-1", action, {}, "2010-05-08")
    with pytest.raises(ValueError, match="read-only"):
        list(client.query_api_pages("iam", "us-east-1", action, {}, "2010-05-08"))
    assert fixture_mode.seen == []


@pytest.mark.parametrize("action", WRITES)
def test_json_calls_refuse_anything_but_a_read(fixture_mode: FakeServer, action: str) -> None:
    with pytest.raises(ValueError, match="read-only"):
        AwsClient(SESSION).json_api("cloudtrail", "us-east-1", TRAIL + action, {})
    assert fixture_mode.seen == []


@pytest.mark.parametrize("name", ["Action", "action", "Version"])
def test_parameters_cannot_replace_the_checked_action(fixture_mode: FakeServer, name: str) -> None:
    with pytest.raises(ValueError, match="read-only"):
        AwsClient(SESSION).query_api("iam", "us-east-1", "GetUser", {name: "DeleteUser"}, "v")
    assert fixture_mode.seen == []


@pytest.mark.parametrize(
    "action", ["GetUser", "ListUsers", "DescribeRegions", "GenerateCredentialReport"]
)
def test_reads_are_sent(fixture_mode: FakeServer, action: str) -> None:
    fixture_mode.route("/", Reply(200, b"<R/>"))
    AwsClient(SESSION).query_api("iam", "us-east-1", action, {}, "2010-05-08")
    assert f"Action={action}" in fixture_mode.seen[0].body.decode()


@pytest.mark.parametrize("action", ["GetCallerIdentity", "GetSessionToken", "AssumeRole"])
def test_the_broker_helper_makes_its_sts_calls(fixture_mode: FakeServer, action: str) -> None:
    fixture_mode.route("/", Reply(200, b"<R/>"))
    aws_query(SESSION, "sts", "us-east-1", action, {}, "2011-06-15")
    assert f"Action={action}" in fixture_mode.seen[0].body.decode()


@pytest.mark.parametrize(
    ("service", "action"),
    [("iam", "GetUser"), ("iam", "AssumeRole"), ("sts", "GetFederationToken"), ("sts", "DeleteX")],
)
def test_the_broker_helper_makes_no_other_call(
    fixture_mode: FakeServer, service: str, action: str
) -> None:
    with pytest.raises(ValueError, match="STS"):
        aws_query(SESSION, service, "us-east-1", action, {}, "2011-06-15")
    assert fixture_mode.seen == []
