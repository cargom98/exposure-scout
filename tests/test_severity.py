"""Severity rules and confirmation adjustments."""

from __future__ import annotations

from exposure_scout.models import Finding
from exposure_scout.severity import assign, base_severity, lower


def f(service: str, rtype: str, details: dict | None = None) -> Finding:
    return Finding("1", "", "us-east-1", service, rtype, "r", details=details or {})


def test_base_severities() -> None:
    assert base_severity(f("lambda", "function-url", {"auth_type": "NONE"}))[0] == "critical"
    assert base_severity(f("lambda", "function-url", {"auth_type": "AWS_IAM"}))[0] == "low"
    assert base_severity(f("s3", "bucket"))[0] == "high"
    sg_ssh = {"rules_open_to_world": [{"protocol": "tcp", "from_port": 22, "to_port": 22}]}
    sg_web = {"rules_open_to_world": [{"protocol": "tcp", "from_port": 443, "to_port": 443}]}
    sg_all = {"rules_open_to_world": [{"protocol": "-1"}]}
    sg_range = {"rules_open_to_world": [{"protocol": "tcp", "from_port": 3000, "to_port": 4000}]}
    assert base_severity(f("ec2", "security-group", sg_ssh))[0] == "critical"
    assert base_severity(f("ec2", "security-group", sg_web))[0] == "medium"
    assert base_severity(f("ec2", "security-group", sg_all))[0] == "critical"
    assert base_severity(f("ec2", "security-group", sg_range))[0] == "critical"
    inst_ssh = {"security_group_rules_open_to_world": sg_ssh["rules_open_to_world"]}
    inst_web = {"security_group_rules_open_to_world": sg_web["rules_open_to_world"]}
    assert base_severity(f("ec2", "instance", inst_ssh))[0] == "high"
    assert base_severity(f("ec2", "instance", inst_web))[0] == "medium"
    assert base_severity(f("ec2", "instance", {}))[0] == "low"
    assert base_severity(f("rds", "db-instance"))[0] == "high"
    assert base_severity(f("eks", "cluster", {"open_to_world": True}))[0] == "high"
    assert base_severity(f("eks", "cluster", {"open_to_world": False}))[0] == "medium"
    assert base_severity(f("opensearch", "domain"))[0] == "high"
    assert base_severity(f("elb", "application-load-balancer"))[0] == "medium"
    assert base_severity(f("apigateway", "rest-api"))[0] == "medium"
    assert base_severity(f("apigateway", "rest-api", {"disable_execute_api_endpoint": True}))[0] == "low"
    assert base_severity(f("cloudfront", "distribution", {"enabled": True}))[0] == "low"
    assert base_severity(f("cloudfront", "distribution", {"enabled": False}))[0] == "info"
    assert base_severity(f("route53", "dangling-dns"))[0] == "high"
    assert base_severity(f("route53", "dangling-dns-unverified"))[0] == "medium"


def test_confirmation_adjustments() -> None:
    cases = {
        "confirmed-reachable": "critical",
        "filtered": "high",
        "unreachable": "medium",
        "unresolved": "medium",
        "not-checked": "critical",
        "skipped": "critical",
    }
    for status, expected in cases.items():
        x = f("lambda", "function-url", {"auth_type": "NONE"})
        x.confirmation_status = status
        assign(x)
        assert x.severity == expected, status
        assert x.base_severity == "critical"


def test_lower_floors_at_info() -> None:
    assert lower("low", 2) == "info"
    assert lower("info", 2) == "info"
    assert lower("high", 1) == "medium"
