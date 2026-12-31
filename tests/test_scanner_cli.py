"""Multi-account orchestration, error handling, ownership and CLI behaviour."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest

from conftest import client, public_policy
from exposure_scout.aws import Account, base_session, parse_account_ids
from exposure_scout.cli import EXIT_FINDINGS, EXIT_OK, EXIT_SCAN_ERRORS, EXIT_USAGE, main
from exposure_scout.ownership import ownership
from exposure_scout.scanner import ScanConfig, scan


def make_org() -> dict[str, str]:
    org = client("organizations")
    org.create_organization(FeatureSet="ALL")
    ids = {"management": "123456789012"}
    for name in ("prod", "locked"):
        st = org.create_account(Email=f"{name}@example.com", AccountName=name)["CreateAccountStatus"]
        ids[name] = st["AccountId"]
    return ids


def session_for(account_id: str) -> boto3.Session:
    c = client("sts").assume_role(RoleArn=f"arn:aws:iam::{account_id}:role/ExposureAuditRole", RoleSessionName="setup")[
        "Credentials"
    ]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name="us-east-1",
    )


def test_parse_account_ids() -> None:
    accts = parse_account_ids(["111111111111=prod, 222222222222", "333333333333"])
    assert [(a.account_id, a.name) for a in accts] == [
        ("111111111111", "prod"),
        ("222222222222", ""),
        ("333333333333", ""),
    ]
    with pytest.raises(ValueError):
        parse_account_ids(["123"])


def test_ownership_case_insensitive_and_custom_keys() -> None:
    tags = {"App": "shop", "OWNER": "ana", "CostCenter": "42"}
    o = ownership(tags, "111111111111", "prod")
    assert o == {"account_id": "111111111111", "account_name": "prod", "app": "shop", "owner": "ana"}
    o2 = ownership(tags, "111111111111", "prod", keys=["costcenter"])
    assert o2["costcenter"] == "42" and "app" not in o2


def test_multi_account_scan_with_assume_role(aws: None) -> None:
    ids = make_org()
    prod = session_for(ids["prod"]).client("s3")
    prod.create_bucket(Bucket="prod-public-bucket")
    prod.put_bucket_policy(Bucket="prod-public-bucket", Policy=public_policy("prod-public-bucket"))
    prod.put_bucket_tagging(Bucket="prod-public-bucket", Tagging={"TagSet": [{"Key": "team", "Value": "data"}]})
    accounts = [Account(v, k) for k, v in ids.items()]
    result = scan(base_session(), ScanConfig(accounts=accounts, regions=["us-east-1"]))
    assert result.errors == []
    buckets = [f for f in result.findings if f.service == "s3"]
    assert [(f.account_id, f.resource_id) for f in buckets] == [(ids["prod"], "prod-public-bucket")]
    assert buckets[0].owner["team"] == "data"
    assert buckets[0].owner["account_name"] == "prod"
    assert {a["account_name"] for a in result.accounts} == {"management", "prod", "locked"}
    assert all(result.regions[a] == ["us-east-1"] for a in ids.values())


def test_assume_role_failure_recorded_not_fatal(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    ids = make_org()
    import exposure_scout.scanner as scanner

    real = scanner.assume_role

    def flaky(session: boto3.Session, account_id: str, *args: object, **kwargs: object) -> boto3.Session:
        if account_id == ids["locked"]:
            from exposure_scout.aws import AccountAccessError

            raise AccountAccessError("AccessDenied", "not authorized to assume role")
        return real(session, account_id, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(scanner, "assume_role", flaky)
    accounts = [Account(v, k) for k, v in ids.items()]
    result = scan(base_session(), ScanConfig(accounts=accounts, regions=["us-east-1"]))
    assert len(result.errors) == 1
    assert result.errors[0].account_id == ids["locked"]
    assert result.errors[0].code == "AccessDenied"
    assert len(result.accounts) == 3


def test_default_regions_are_enabled_regions(aws: None) -> None:
    ids = make_org()
    result = scan(base_session(), ScanConfig(accounts=[Account(ids["prod"], "prod")], services=["rds"]))
    regions = result.regions[ids["prod"]]
    assert "us-east-1" in regions and "eu-west-1" in regions
    assert len(regions) > 10


def test_cli_outputs_and_exit_codes(aws: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ids = make_org()
    prod = session_for(ids["prod"]).client("s3")
    prod.create_bucket(Bucket="prod-public-bucket")
    prod.put_bucket_policy(Bucket="prod-public-bucket", Policy=public_policy("prod-public-bucket"))

    rc = main(
        [
            "--organization",
            "--regions",
            "us-east-1",
            "--format",
            "json",
            "csv",
            "markdown",
            "sarif",
            "--output-dir",
            str(tmp_path),
            "--quiet",
        ]
    )
    assert rc == EXIT_OK
    for ext in ("json", "csv", "md", "sarif"):
        assert (tmp_path / f"exposure-scout.{ext}").exists()
    doc = json.loads((tmp_path / "exposure-scout.json").read_text())
    assert len(doc["accounts"] if "accounts" in doc else doc["metadata"]["accounts"]) == 3

    rc = main(
        ["--organization", "--regions", "us-east-1", "--fail-on", "high", "--quiet", "--output", str(tmp_path / "r.md")]
    )
    assert rc == EXIT_FINDINGS
    rc = main(
        [
            "--organization",
            "--regions",
            "us-east-1",
            "--fail-on",
            "critical",
            "--quiet",
            "--output",
            str(tmp_path / "r.md"),
        ]
    )
    assert rc == EXIT_OK


def test_cli_explicit_accounts_and_profile_option(aws: None, tmp_path: Path) -> None:
    ids = make_org()
    out = tmp_path / "o.json"
    rc = main(
        [
            "--accounts",
            f"{ids['prod']}=prod",
            "--regions",
            "us-east-1",
            "--format",
            "json",
            "--output",
            str(out),
            "--quiet",
            "--role-name",
            "ExposureAuditRole",
        ]
    )
    assert rc == EXIT_OK
    doc = json.loads(out.read_text())
    assert doc["metadata"]["accounts"] == [{"account_id": ids["prod"], "account_name": "prod"}]
    from exposure_scout.cli import build_parser

    assert build_parser().parse_args(["--profile", "audit"]).profile == "audit"


def test_cli_invalid_account_is_usage_error(aws: None, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--accounts", "abc", "--quiet"]) == EXIT_USAGE


def test_cli_confirm_prints_warning_and_uses_mock(
    aws: None, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = make_org()
    prod = session_for(ids["prod"]).client("s3")
    prod.create_bucket(Bucket="prod-public-bucket")
    prod.put_bucket_policy(Bucket="prod-public-bucket", Policy=public_policy("prod-public-bucket"))
    import exposure_scout.scanner as scanner
    from exposure_scout.confirm import Network

    seen: dict[str, bool] = {}
    real_scan = scanner.scan

    def patched(session: boto3.Session, cfg: object) -> object:
        cfg.network = Network(  # type: ignore[attr-defined]
            resolve=lambda h: ["192.0.2.1"],
            tcp_connect=lambda ip, p, t: ("timeout", "timed out"),
            tls_handshake=lambda *a: {},
            http_request=lambda *a: {},
        )
        seen["ok"] = True
        return real_scan(session, cfg)  # type: ignore[arg-type]

    monkeypatch.setattr("exposure_scout.cli.scan", patched)
    out = tmp_path / "c.json"
    rc = main(
        ["--accounts", ids["prod"], "--regions", "us-east-1", "--confirm", "--format", "json", "--output", str(out)]
    )
    assert rc == EXIT_OK
    assert "authorized" in capsys.readouterr().err
    doc = json.loads(out.read_text())
    s3 = [f for f in doc["findings"] if f["service"] == "s3"][0]
    assert s3["confirmation_status"] == "filtered"
    assert s3["base_severity"] == "high" and s3["severity"] == "medium"
    assert seen["ok"]


def test_scan_errors_exit_code(aws: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ids = make_org()
    import exposure_scout.cli as cli
    from exposure_scout.models import ScanError

    real = cli.scan

    def with_error(session: boto3.Session, cfg: object) -> object:
        res = real(session, cfg)  # type: ignore[arg-type]
        res.errors.append(ScanError(ids["prod"], "us-east-1", "rds", "x", "AccessDenied", "d"))
        return res

    monkeypatch.setattr(cli, "scan", with_error)
    args = ["--accounts", ids["prod"], "--regions", "us-east-1", "--quiet", "--output", str(tmp_path / "x.md")]
    assert main(args) == EXIT_OK
    assert main([*args, "--fail-on-errors"]) == EXIT_SCAN_ERRORS
