"""Fill the simulated AWS with a careless account and a careful one. Runs in the moto container.

Starts from nothing each time, so that a check never depends on the one before it.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from typing import Any

import boto3  # type: ignore[import-untyped]
from botocore.config import Config

URL, CA, REGION = "https://sts.amazonaws.com", "/tls/ca.pem", "us-east-1"
CARELESS, CAREFUL = "123456789012", "210987654321"
ROLE = "audidash-audit"


def client(service: str, keys: dict[str, str]) -> Any:
    return boto3.client(
        service,
        region_name=REGION,
        verify=CA,
        # Path style, as the plugin asks: a bucket name never becomes a host name.
        config=Config(
            s3={"addressing_style": "path", "us_east_1_regional_endpoint": "regional"},
        ),
        aws_access_key_id=keys["AccessKeyId"],
        aws_secret_access_key=keys["SecretAccessKey"],
        aws_session_token=keys.get("SessionToken"),
    )


def reset() -> None:
    import ssl

    context = ssl.create_default_context(cafile=CA)
    request = urllib.request.Request(f"{URL}/moto-api/reset", method="POST")  # noqa: S310
    urllib.request.urlopen(request, context=context, timeout=20).close()  # noqa: S310  # nosec B310


def open_group(keys: dict[str, str], cidr: str) -> None:
    ec2 = client("ec2", keys)
    group = ec2.create_security_group(GroupName="ssh", Description="lab")["GroupId"]
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": cidr}]}
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[rule])


def database(keys: dict[str, str], *, encrypted: bool) -> None:
    client("rds", keys).create_db_instance(
        DBInstanceIdentifier="lab-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="lab",
        MasterUserPassword="Lab-only-Password-42",  # noqa: S106  # nosec B106 - no real database
        AllocatedStorage=20,
        StorageEncrypted=encrypted,
    )


def careless(keys: dict[str, str]) -> None:
    s3 = client("s3", keys)
    s3.create_bucket(Bucket="lab-public-bucket")
    owner = {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}
    s3.put_bucket_ownership_controls(Bucket="lab-public-bucket", OwnershipControls=owner)
    s3.put_bucket_acl(Bucket="lab-public-bucket", ACL="public-read")
    open_group(keys, "0.0.0.0/0")
    iam = client("iam", keys)
    iam.create_user(UserName="no-mfa-user")
    iam.create_login_profile(UserName="no-mfa-user", Password="Lab-only-Password-42")  # noqa: S106  # nosec B106
    database(keys, encrypted=False)


def careful(keys: dict[str, str]) -> None:
    block = dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
    )
    s3 = client("s3", keys)
    s3.create_bucket(Bucket="lab-private-bucket")
    client("iam", keys).create_user(UserName="no-console-user")
    s3.put_public_access_block(Bucket="lab-private-bucket", PublicAccessBlockConfiguration=block)
    open_group(keys, "10.0.0.0/8")
    client("ec2", keys).enable_ebs_encryption_by_default()
    database(keys, encrypted=True)


def main() -> None:
    os.environ["AWS_STS_REGIONAL_ENDPOINTS"] = "legacy"  # sts.amazonaws.com, as the broker asks
    reset()
    root = {"AccessKeyId": "testing", "SecretAccessKey": "testing"}
    iam = client("iam", root)
    iam.create_user(UserName="auditor")
    keys = iam.create_access_key(UserName="auditor")["AccessKey"]
    careless(root)
    arn = f"arn:aws:iam::{CAREFUL}:role/{ROLE}"
    other = client("sts", root).assume_role(RoleArn=arn, RoleSessionName="seed")["Credentials"]
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"AWS": f"arn:aws:iam::{CARELESS}:root"}}]}  # fmt: skip
    client("iam", other).create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps(trust))
    careful(other)
    answer = {"id": keys["AccessKeyId"], "key": keys["SecretAccessKey"], "role": arn,
              "weak": CARELESS, "hardened": CAREFUL}  # fmt: skip
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
