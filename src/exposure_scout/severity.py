"""Severity assignment: a small, documented rule set.

Base severity (from configuration alone):

===============================================  ========
Condition                                        Base
===============================================  ========
Lambda function URL with AuthType NONE           critical
Public S3 bucket (policy or ACL, not blocked)    high
Security group open to the world on all traffic  critical
  or on a sensitive port (SSH, RDP, databases,
  caches, search, Docker API, ...)
Security group open to the world on other ports  medium
EC2 instance with public IP and a world-open SG  high
  rule on a sensitive port or all traffic
EC2 instance with public IP and any other        medium
  world-open SG rule
EC2 instance with public IP, no world-open rule  low
Elastic IP                                       low
RDS/Aurora instance publicly accessible          high
EKS public endpoint open to 0.0.0.0/0 or ::/0    high
EKS public endpoint restricted by CIDR           medium
OpenSearch domain outside a VPC                  high
Internet-facing load balancer                    medium
API Gateway REST/HTTP/WebSocket API              medium
API Gateway with execute-api endpoint disabled   low
CloudFront distribution (enabled)                low
CloudFront distribution (disabled)               info
Lambda function URL with AWS_IAM                 low
Dangling DNS record                              high
Dangling DNS record, inventory incomplete        medium
===============================================  ========

Confirmation adjustment (only when --confirm ran):

- confirmed-reachable: unchanged.
- filtered (packets dropped, timeouts): one level lower.
- unreachable (connection refused, or no listener on the probed ports): two levels lower.
- unresolved (DNS name does not resolve): two levels lower.
- skipped / not-checked: unchanged.
- Route 53 dangling-DNS findings: unchanged, because a name that no longer
  resolves can still be a takeover risk.

Severity never drops below info.
"""

from __future__ import annotations

from exposure_scout.collectors.ec2 import SENSITIVE_PORTS
from exposure_scout.models import SEVERITIES, Finding


def lower(severity: str, steps: int) -> str:
    idx = SEVERITIES.index(severity)
    return SEVERITIES[min(len(SEVERITIES) - 1, idx + steps)]


def _rules_sensitive(rules: list[dict]) -> bool:
    for r in rules:
        if r.get("protocol") == "-1":
            return True
        start, end = r.get("from_port"), r.get("to_port")
        if start is None or end is None:
            continue
        if any(int(start) <= p <= int(end) for p in SENSITIVE_PORTS):
            return True
    return False


def base_severity(f: Finding) -> tuple[str, str]:
    d = f.details
    rt = f.resource_type
    if f.service == "lambda":
        if d.get("auth_type") == "NONE":
            return "critical", "function URL requires no authentication"
        return "low", "function URL requires AWS_IAM authentication"
    if f.service == "s3":
        return "high", "bucket is publicly accessible"
    if f.service == "ec2" and rt == "security-group":
        rules = d.get("rules_open_to_world", [])
        if _rules_sensitive(rules):
            return "critical", "world-open rule on all traffic or a sensitive port"
        return "medium", "world-open rule on non-sensitive ports"
    if f.service == "ec2" and rt == "instance":
        rules = d.get("security_group_rules_open_to_world", [])
        if rules and _rules_sensitive(rules):
            return "high", "public IP and world-open rule on all traffic or a sensitive port"
        if rules:
            return "medium", "public IP and world-open rule"
        return "low", "public IP but no security group rule open to the world"
    if f.service == "ec2" and rt == "elastic-ip":
        return "low", "allocated Elastic IP"
    if f.service == "rds":
        return "high", "database instance is publicly accessible"
    if f.service == "eks":
        if d.get("open_to_world"):
            return "high", "public Kubernetes API open to the internet"
        return "medium", "public Kubernetes API restricted by CIDR"
    if f.service == "opensearch":
        return "high", "domain endpoint is public (not in a VPC)"
    if f.service == "elb":
        return "medium", "internet-facing load balancer (exposure depends on listeners/targets)"
    if f.service == "apigateway":
        if d.get("disable_execute_api_endpoint"):
            return "low", "default execute-api endpoint disabled"
        return "medium", "public API endpoint (authorization not evaluated)"
    if f.service == "cloudfront":
        if d.get("enabled"):
            return "low", "CloudFront distribution is a deliberate public entry point"
        return "info", "CloudFront distribution is disabled"
    if f.service == "route53":
        if rt == "dangling-dns-unverified":
            return "medium", "possible dangling record; inventory incomplete"
        return "high", "dangling DNS record (possible subdomain takeover)"
    return "medium", "default"


ADJUST = {
    "confirmed-reachable": 0,
    "filtered": 1,
    "unreachable": 2,
    "unresolved": 2,
}


def assign(f: Finding) -> None:
    base, reason = base_severity(f)
    f.base_severity = base
    steps = ADJUST.get(f.confirmation_status, 0)
    if f.service == "route53":
        # A dangling name that no longer resolves is still a takeover risk, so
        # confirmation never lowers dangling-DNS findings.
        steps = 0
    f.severity = lower(base, steps)
    if steps:
        f.severity_reason = f"{reason}; lowered {steps} level(s) because confirmation was {f.confirmation_status}"
    elif f.confirmation_status == "confirmed-reachable":
        f.severity_reason = f"{reason}; confirmed reachable from the scanner"
    else:
        f.severity_reason = reason
