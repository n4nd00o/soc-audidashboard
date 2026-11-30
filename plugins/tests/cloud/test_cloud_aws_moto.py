"""The AWS plugins against a real (emulated) AWS API: ``moto_server`` over self-signed TLS.

Runs only with ``AUDIDASH_AWS_MOTO=1`` (the CI ``aws-moto`` job). The test starts ``moto_server``
on 127.0.0.1 with a certificate minted by the SDK's ``tls_fixture`` helper, seeds a weak account
with boto3 (dev-only) and runs each plugin through the SDK in fixture mode: the SDK signs and
sends real SigV4 requests to moto, which parses them like AWS. moto cannot back-date resources,
so key-age findings stay covered by the recorded-fixture tests.
"""

import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from cloud_harness import PluginRun, aws_payload, run_cloud_plugin
from tls_fixture import _mint

pytestmark = [
    pytest.mark.aws_moto,
    pytest.mark.skipif(
        os.environ.get("AUDIDASH_AWS_MOTO") != "1", reason="set AUDIDASH_AWS_MOTO=1 to run"
    ),
]

REGION = "us-east-1"
START_TIMEOUT_S = 60.0


@dataclass(frozen=True)
class MotoServer:
    base_url: str
    ca_file: Path


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until_up(url: str, ca_file: Path, process: subprocess.Popen[bytes]) -> None:
    context = ssl.create_default_context(cafile=str(ca_file))
    deadline = time.monotonic() + START_TIMEOUT_S
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("moto_server exited before it was ready")
        try:
            urllib.request.urlopen(url + "/moto-api/", context=context, timeout=2)  # noqa: S310  # nosec B310
            return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("moto_server did not start in time")


def seed_weak_account(url: str, ca_file: Path) -> None:
    """A public bucket, an open security group, a console user without MFA, an unencrypted DB."""
    import boto3  # dev-only dependency

    def client(service: str):  # type: ignore[no-untyped-def]
        return boto3.client(
            service,
            region_name=REGION,
            endpoint_url=url,
            verify=str(ca_file),
            aws_access_key_id="testing",  # moto accepts anything; never a real key
            aws_secret_access_key="testing",  # noqa: S106  # nosec B106
        )

    s3 = client("s3")
    s3.create_bucket(Bucket="audit-public-bucket")
    s3.put_bucket_ownership_controls(
        Bucket="audit-public-bucket",
        OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]},
    )
    s3.put_bucket_acl(Bucket="audit-public-bucket", ACL="public-read")

    ec2 = client("ec2")
    group = ec2.create_security_group(GroupName="open-ssh", Description="weak group")
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    iam = client("iam")
    iam.create_user(UserName="no-mfa-user")
    iam.create_login_profile(
        UserName="no-mfa-user",
        Password="Corr3ct-Horse-Battery!",  # noqa: S106 - throwaway value for moto
        PasswordResetRequired=False,
    )

    rds = client("rds")
    rds.create_db_instance(
        DBInstanceIdentifier="db-clear",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="Corr3ct-Horse-Battery!",
        AllocatedStorage=20,
        StorageEncrypted=False,
    )


@pytest.fixture(scope="module")
def moto(tmp_path_factory: pytest.TempPathFactory) -> Iterator[MotoServer]:
    workdir = tmp_path_factory.mktemp("moto")
    ca_file, cert_file, key_file = _mint(workdir)
    port = _free_port()
    url = f"https://127.0.0.1:{port}"
    code = (
        "import sys; from moto.server import main; "
        "main(['-H','127.0.0.1','-p',sys.argv[1],'-c',sys.argv[2],'-k',sys.argv[3]])"
    )
    process = subprocess.Popen(  # noqa: S603  # nosec B603 - fixed interpreter and arguments
        [sys.executable, "-c", code, str(port), str(cert_file), str(key_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_until_up(url, ca_file, process)
        seed_weak_account(url, ca_file)
        yield MotoServer(url, ca_file)
    finally:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()


def execute(plugin: str, server: MotoServer) -> PluginRun:
    result = run_cloud_plugin(plugin, server, aws_payload((REGION,)))  # type: ignore[arg-type]
    assert result.returncode == 0, result.stderr
    assert result.output is not None
    return result


def test_s3_plugin_finds_the_public_bucket(moto: MotoServer) -> None:
    result = execute("aws-s3-public-buckets", moto)
    assert {"S3-ACL-PUBLIC", "S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE"} <= set(result.ids)
    assert all("audit-public-bucket" in f.evidence for f in result.output.findings)  # type: ignore[union-attr]


def test_security_group_plugin_finds_the_open_ssh_group(moto: MotoServer) -> None:
    result = execute("aws-security-groups-open", moto)
    assert "SG-OPEN-PORT-22" in result.ids


def test_iam_plugin_finds_the_console_user_without_mfa(moto: MotoServer) -> None:
    result = execute("aws-iam-mfa-and-keys", moto)
    assert "IAM-CONSOLE-USER-NO-MFA" in result.ids
    assert any(f.item_key == "no-mfa-user" for f in result.output.findings)  # type: ignore[union-attr]


def test_root_plugin_finds_the_root_without_mfa(moto: MotoServer) -> None:
    result = execute("aws-root-account", moto)
    assert "ROOT-NO-MFA" in result.ids


def test_cloudtrail_plugin_finds_no_trail(moto: MotoServer) -> None:
    result = execute("aws-cloudtrail", moto)
    assert result.ids == ["CLOUDTRAIL-NO-TRAIL"]


def test_encryption_plugin_finds_ebs_default_off_and_the_clear_database(moto: MotoServer) -> None:
    result = execute("aws-ebs-rds-encryption", moto)
    assert {"EBS-DEFAULT-ENCRYPTION-OFF", "RDS-STORAGE-NOT-ENCRYPTED"} <= set(result.ids)
