"""Shared fixtures. All AWS calls are mocked with moto; no network access."""

from __future__ import annotations

import io
import json
import os
import zipfile
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from moto import mock_aws

os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SECURITY_TOKEN"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ.pop("AWS_PROFILE", None)

from exposure_scout.collectors.base import CollectContext  # noqa: E402

ACCOUNT = "123456789012"


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


def make_ctx(region: str = "us-east-1", account_id: str = ACCOUNT, name: str = "master") -> CollectContext:
    return CollectContext(
        session=boto3.Session(region_name=region),
        account_id=account_id,
        account_name=name,
        region=region,
    )


def client(service: str, region: str = "us-east-1") -> Any:
    return boto3.client(service, region_name=region)


def make_vpc() -> tuple[str, str]:
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a")
    return vpc, subnet["Subnet"]["SubnetId"]


def make_lambda_role() -> str:
    iam = client("iam")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    return iam.create_role(RoleName="lambda-role", AssumeRolePolicyDocument=json.dumps(doc))["Role"]["Arn"]


def make_function(name: str, auth: str | None = "NONE") -> str:
    lam = client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "def handler(e, c):\n    return 1\n")
    arn = lam.create_function(
        FunctionName=name,
        Runtime="python3.12",
        Role=make_lambda_role() if not _role_exists() else _role_arn(),
        Handler="app.handler",
        Code={"ZipFile": buf.getvalue()},
    )["FunctionArn"]
    if auth:
        lam.create_function_url_config(FunctionName=name, AuthType=auth)
    return arn


def _role_exists() -> bool:
    try:
        client("iam").get_role(RoleName="lambda-role")
        return True
    except Exception:  # noqa: BLE001
        return False


def _role_arn() -> str:
    return client("iam").get_role(RoleName="lambda-role")["Role"]["Arn"]


def public_policy(bucket: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/*",
                }
            ],
        }
    )
