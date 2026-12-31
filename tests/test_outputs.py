"""Output formats and summaries."""

from __future__ import annotations

import csv
import io
import json

from exposure_scout.models import Finding, ScanError, ScanResult, Target
from exposure_scout.outputs import render, summarize


def sample(mocked: bool = False) -> ScanResult:
    r = ScanResult(tool_version="0.1.0", started_at="2026-12-31T00:00:00+00:00", mocked=mocked)
    r.accounts = [
        {"account_id": "111111111111", "account_name": "prod"},
        {"account_id": "222222222222", "account_name": "dev"},
    ]
    a = Finding(
        "111111111111",
        "prod",
        "us-east-1",
        "lambda",
        "function-url",
        "fn",
        targets=[Target("abc.lambda-url.us-east-1.on.aws", [443])],
        exposure="Lambda function URL with AuthType NONE (no authentication)",
        details={"auth_type": "NONE"},
        severity="critical",
    )
    a.owner = {"account_id": "111111111111", "account_name": "prod", "owner": "team|a"}
    b = Finding(
        "111111111111",
        "prod",
        "us-east-1",
        "elb",
        "application-load-balancer",
        "alb",
        targets=[Target("alb.elb.amazonaws.com", [443])],
        exposure="internet-facing load balancer",
        severity="medium",
    )
    r.findings = [a, b]
    r.errors = [ScanError("222222222222", "eu-west-1", "rds", "rds:DescribeDBInstances", "AccessDenied", "denied")]
    return r


def test_summary_counts() -> None:
    s = summarize(sample())
    assert s["total_findings"] == 2
    assert s["by_severity"]["critical"] == 1 and s["by_severity"]["medium"] == 1
    assert s["by_service"] == {"elb": 1, "lambda": 1}
    assert s["by_account"]["222222222222"]["total"] == 0
    assert s["by_account"]["111111111111"]["critical"] == 1
    assert s["errors"] == 1


def test_json_output() -> None:
    doc = json.loads(render(sample(), "json"))
    assert doc["metadata"]["tool"] == "exposure-scout"
    assert len(doc["findings"]) == 2
    assert doc["errors"][0]["code"] == "AccessDenied"
    assert doc["findings"][0]["targets"][0]["host"].startswith("abc.")


def test_csv_output() -> None:
    rows = list(csv.DictReader(io.StringIO(render(sample(), "csv"))))
    assert len(rows) == 2
    assert rows[0]["severity"] == "critical"
    assert rows[0]["hosts"] == "abc.lambda-url.us-east-1.on.aws"
    assert "owner=team|a" in rows[0]["owner"]


def test_markdown_output_and_mock_label() -> None:
    md = render(sample(mocked=True), "markdown")
    assert "MOCKED EXAMPLE DATA" in md
    assert "## Summary by account" in md
    assert "## Summary by service" in md
    assert "team\\|a" in md
    assert "AccessDenied" in md
    assert "MOCKED" not in render(sample(), "markdown")


def test_sarif_output() -> None:
    doc = json.loads(render(sample(), "sarif"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "exposure-scout"
    levels = {r["properties"]["severity"]: r["level"] for r in run["results"]}
    assert levels == {"critical": "error", "medium": "warning"}
    assert len(run["invocations"][0]["toolExecutionNotifications"]) == 1
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids for r in run["results"])
