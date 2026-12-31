"""AWS session helpers: retries, Organizations account discovery, role assumption."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

RETRY_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10},
    connect_timeout=10,
    read_timeout=60,
    user_agent_extra="exposure-scout",
)

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")


class AccountAccessError(Exception):
    """Raised when an account cannot be accessed (for example, AssumeRole failed)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Account:
    account_id: str
    name: str = ""


def base_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=region or "us-east-1")


def client(session: boto3.Session, service: str, region: str | None = None) -> Any:
    return session.client(service, region_name=region, config=RETRY_CONFIG)  # type: ignore[call-overload]


def error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "ClientError"))
    return type(exc).__name__


def error_message(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Message", str(exc)))
    return str(exc)


def paginate(cl: Any, operation: str, key: str, **kwargs: Any) -> list[Any]:
    """Collect ``key`` across all pages, using a paginator when botocore has one."""
    if cl.can_paginate(operation):
        items: list[Any] = []
        for page in cl.get_paginator(operation).paginate(**kwargs):
            items.extend(page.get(key, []) or [])
        return items
    result = getattr(cl, operation)(**kwargs)
    return list(result.get(key, []) or [])


def list_organization_accounts(session: boto3.Session) -> list[Account]:
    """List ACTIVE accounts via Organizations (management or delegated admin account)."""
    org = client(session, "organizations")
    accounts: list[Account] = []
    for item in paginate(org, "list_accounts", "Accounts"):
        status = item.get("State") or item.get("Status")
        if status and status != "ACTIVE":
            continue
        accounts.append(Account(item["Id"], item.get("Name", "")))
    return accounts


def parse_account_ids(values: list[str]) -> list[Account]:
    """Parse ``--accounts`` values: ``111122223333`` or ``111122223333=prod``."""
    accounts: list[Account] = []
    for raw in values:
        for part in re.split(r"[,\s]+", raw.strip()):
            if not part:
                continue
            acct, _, name = part.partition("=")
            if not ACCOUNT_ID_RE.match(acct):
                raise ValueError(f"invalid AWS account id: {part!r} (expected 12 digits)")
            accounts.append(Account(acct, name))
    return accounts


def caller_identity(session: boto3.Session) -> dict[str, str]:
    ident = client(session, "sts").get_caller_identity()
    return {"account_id": ident["Account"], "arn": ident["Arn"]}


def assume_role(
    session: boto3.Session,
    account_id: str,
    role_name: str,
    external_id: str | None = None,
    session_name: str = "exposure-scout",
) -> boto3.Session:
    """Assume ``role_name`` (name or ARN; ``{account_id}`` placeholder allowed) in an account."""
    try:
        partition = session.get_partition_for_region(session.region_name or "us-east-1")
    except Exception:  # pragma: no cover - defensive
        partition = "aws"
    if role_name.startswith("arn:"):
        role_arn = role_name.replace("{account_id}", account_id)
    else:
        role_arn = f"arn:{partition}:iam::{account_id}:role/{role_name}"
    kwargs: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": session_name}
    if external_id:
        kwargs["ExternalId"] = external_id
    try:
        creds = client(session, "sts").assume_role(**kwargs)["Credentials"]
    except (ClientError, BotoCoreError) as exc:
        raise AccountAccessError(error_code(exc), f"assume role {role_arn}: {error_message(exc)}") from exc
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=session.region_name or "us-east-1",
    )


def enabled_regions(session: boto3.Session) -> list[str]:
    """Regions enabled for this account (opt-in regions only when opted in)."""
    ec2 = client(session, "ec2", session.region_name or "us-east-1")
    regions = ec2.describe_regions(Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])[
        "Regions"
    ]
    return sorted(r["RegionName"] for r in regions)
