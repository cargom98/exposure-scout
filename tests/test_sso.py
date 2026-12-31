"""IAM Identity Center (--sso) mode tests. No network and no real AWS calls.

SSO portal calls (list_accounts, get_role_credentials) are stubbed with botocore Stubber.
Token caches are written to a temporary HOME directory.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber
from moto import mock_aws

from conftest import public_policy
from exposure_scout.cli import EXIT_OK, EXIT_USAGE, main
from exposure_scout.sso import (
    SSOAccountError,
    SSOError,
    get_account_session,
    list_sso_accounts,
    load_access_token,
    load_sso_settings,
)

START_URL = "https://example.awsapps.com/start"
SESSION_NAME = "corp"


def _stamp(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for var in ("AWS_PROFILE", "AWS_CONFIG_FILE"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / ".aws" / "sso" / "cache").mkdir(parents=True)
    # botocore resolves the cache directory at import time, so point it at the temp HOME.
    from botocore.tokens import SSOTokenProvider

    monkeypatch.setattr(SSOTokenProvider, "_SSO_TOKEN_CACHE_DIR", str(tmp_path / ".aws" / "sso" / "cache"))
    monkeypatch.setattr("exposure_scout.sso.token_cache_dir", lambda: str(tmp_path / ".aws" / "sso" / "cache"))
    return tmp_path


def write_config(home: Path, kind: str) -> None:
    if kind == "session":
        text = f"""[sso-session {SESSION_NAME}]
sso_start_url = {START_URL}
sso_region = eu-west-1
sso_registration_scopes = sso:account:access

[profile scanner]
sso_session = {SESSION_NAME}
region = us-east-1
"""
    else:
        text = f"""[profile scanner]
sso_start_url = {START_URL}
sso_region = eu-west-1
sso_account_id = 111111111111
sso_role_name = ExposureScanner
region = us-east-1
"""
    (home / ".aws" / "config").write_text(text)


def write_token(home: Path, kind: str, expires: timedelta = timedelta(hours=4)) -> None:
    key_src = SESSION_NAME if kind == "session" else START_URL
    key = hashlib.sha1(key_src.encode()).hexdigest()  # noqa: S324 - cache file naming
    token: dict[str, Any] = {
        "startUrl": START_URL,
        "region": "eu-west-1",
        "accessToken": "cached-access-token",
        "expiresAt": _stamp(expires),
    }
    (home / ".aws" / "sso" / "cache" / f"{key}.json").write_text(json.dumps(token))


@pytest.mark.parametrize("kind", ["session", "legacy"])
def test_reads_cached_token_for_both_profile_styles(home: Path, kind: str) -> None:
    write_config(home, kind)
    write_token(home, kind)
    session = boto3.Session(profile_name="scanner")
    settings = load_sso_settings(session, "scanner")
    assert settings.sso_region == "eu-west-1"
    assert (settings.session_name == SESSION_NAME) == (kind == "session")
    assert load_access_token(session, settings) == "cached-access-token"


def test_sso_region_override(home: Path) -> None:
    write_config(home, "session")
    settings = load_sso_settings(boto3.Session(profile_name="scanner"), "scanner", "us-east-1")
    assert settings.sso_region == "us-east-1"


@pytest.mark.parametrize("kind", ["session", "legacy"])
def test_expired_token_asks_for_login(home: Path, kind: str) -> None:
    write_config(home, kind)
    write_token(home, kind, expires=timedelta(hours=-1))
    session = boto3.Session(profile_name="scanner")
    settings = load_sso_settings(session, "scanner")
    with pytest.raises(SSOError, match="aws sso login --profile scanner"):
        load_access_token(session, settings)


@pytest.mark.parametrize("kind", ["session", "legacy"])
def test_missing_token_asks_for_login(home: Path, kind: str) -> None:
    write_config(home, kind)
    session = boto3.Session(profile_name="scanner")
    settings = load_sso_settings(session, "scanner")
    with pytest.raises(SSOError, match="aws sso login"):
        load_access_token(session, settings)


def test_non_sso_profile_is_rejected(home: Path) -> None:
    (home / ".aws" / "config").write_text("[profile plain]\nregion = us-east-1\n")
    with pytest.raises(SSOError, match="not an IAM Identity Center profile"):
        load_sso_settings(boto3.Session(profile_name="plain"), "plain")


def _sso_client() -> Any:
    return boto3.client("sso", region_name="eu-west-1", aws_access_key_id="x", aws_secret_access_key="y")


def test_list_accounts_paginates_and_keeps_names() -> None:
    client = _sso_client()
    with Stubber(client) as stub:
        stub.add_response(
            "list_accounts",
            {
                "accountList": [{"accountId": "111111111111", "accountName": "prod"}],
                "nextToken": "page2",
            },
            {"accessToken": "tok", "maxResults": 100},
        )
        stub.add_response(
            "list_accounts",
            {"accountList": [{"accountId": "222222222222", "accountName": "dev"}]},
            {"accessToken": "tok", "maxResults": 100, "nextToken": "page2"},
        )
        accounts = list_sso_accounts(client, "tok", "scanner")
    assert [(a.account_id, a.name) for a in accounts] == [
        ("111111111111", "prod"),
        ("222222222222", "dev"),
    ]


def test_list_accounts_unauthorized_asks_for_login() -> None:
    client = _sso_client()
    with Stubber(client) as stub:
        stub.add_client_error("list_accounts", "UnauthorizedException", "expired")
        with pytest.raises(SSOError, match="aws sso login"):
            list_sso_accounts(client, "tok", "scanner")


def test_get_role_credentials_builds_session() -> None:
    client = _sso_client()
    with Stubber(client) as stub:
        stub.add_response(
            "get_role_credentials",
            {
                "roleCredentials": {
                    "accessKeyId": "ASIATEST",
                    "secretAccessKey": "secret",
                    "sessionToken": "session",
                    "expiration": 4102444800000,
                }
            },
            {"roleName": "ExposureScanner", "accountId": "111111111111", "accessToken": "tok"},
        )
        session = get_account_session(client, "tok", "111111111111", "ExposureScanner", "scanner")
    creds = session.get_credentials()
    assert creds is not None and creds.access_key == "ASIATEST"


@pytest.mark.parametrize("code", ["ForbiddenException", "ResourceNotFoundException"])
def test_unassigned_permission_set_is_account_error(code: str) -> None:
    client = _sso_client()
    with Stubber(client) as stub:
        stub.add_client_error("get_role_credentials", code, "No access")
        with pytest.raises(SSOAccountError) as info:
            get_account_session(client, "tok", "333333333333", "ExposureScanner", "scanner")
    assert info.value.code == "PermissionSetNotAssigned"
    assert "not assigned" in info.value.message


@pytest.mark.parametrize(
    "argv",
    [
        ["--sso", "--organization"],
        ["--sso", "--role-name", "ExposureAuditRole"],
        ["--sso", "--external-id", "x"],
        ["--sso", "--no-assume-role"],
        ["--sso-region", "us-east-1"],
        ["--sso-role-name", "Other"],
    ],
)
def test_cli_flag_validation(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(argv)
    assert info.value.code == EXIT_USAGE


def _setup_org_with_public_bucket() -> dict[str, str]:
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    ids = {}
    for name in ("prod", "unassigned"):
        ids[name] = org.create_account(Email=f"{name}@example.com", AccountName=name)["CreateAccountStatus"][
            "AccountId"
        ]
    c = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{ids['prod']}:role/Whatever", RoleSessionName="setup")[
        "Credentials"
    ]
    s3 = boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
    ).client("s3")
    s3.create_bucket(Bucket="sso-prod-public")
    s3.put_bucket_policy(Bucket="sso-prod-public", Policy=public_policy("sso-prod-public"))
    return ids


def test_cli_sso_end_to_end_with_unassigned_account(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_config(home, "session")
    write_token(home, "session")
    with mock_aws():
        ids = _setup_org_with_public_bucket()
        portal = boto3.client("sso", region_name="eu-west-1")
        stub = Stubber(portal)
        stub.add_response(
            "list_accounts",
            {
                "accountList": [
                    {"accountId": ids["prod"], "accountName": "prod-from-sso"},
                    {"accountId": ids["unassigned"], "accountName": "locked-from-sso"},
                ]
            },
            {"accessToken": "cached-access-token", "maxResults": 100},
        )
        creds = boto3.client("sts").assume_role(
            RoleArn=f"arn:aws:iam::{ids['prod']}:role/Whatever", RoleSessionName="sso"
        )["Credentials"]
        stub.add_response(
            "get_role_credentials",
            {
                "roleCredentials": {
                    "accessKeyId": creds["AccessKeyId"],
                    "secretAccessKey": creds["SecretAccessKey"],
                    "sessionToken": creds["SessionToken"],
                    "expiration": 4102444800000,
                }
            },
            {"roleName": "ExposureScanner", "accountId": ids["prod"], "accessToken": "cached-access-token"},
        )
        stub.add_client_error("get_role_credentials", "ForbiddenException", "No access")
        monkeypatch.setattr("exposure_scout.cli.sso_client", lambda region: portal)
        out = tmp_path / "sso.json"
        with stub:
            rc = main(
                [
                    "--sso",
                    "--profile",
                    "scanner",
                    "--regions",
                    "us-east-1",
                    "--format",
                    "json",
                    "--output",
                    str(out),
                    "--quiet",
                ]
            )
    assert rc == EXIT_OK
    doc = json.loads(out.read_text())
    assert {"account_id": ids["prod"], "account_name": "prod-from-sso"} in doc["metadata"]["accounts"]
    s3 = [f for f in doc["findings"] if f["service"] == "s3"]
    assert s3 and s3[0]["account_name"] == "prod-from-sso"
    errs = [e for e in doc["errors"] if e["account_id"] == ids["unassigned"]]
    assert len(errs) == 1
    assert errs[0]["code"] == "PermissionSetNotAssigned"
    assert "not assigned" in errs[0]["message"]


def test_cli_sso_expired_token_message(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_config(home, "legacy")
    write_token(home, "legacy", expires=timedelta(minutes=-5))
    rc = main(["--sso", "--profile", "scanner", "--quiet"])
    assert rc == EXIT_USAGE
    assert "aws sso login --profile scanner" in capsys.readouterr().err
