"""Map Route 53 records to discovered resources and detect dangling DNS."""

from __future__ import annotations

import ipaddress
import re

from exposure_scout.collectors.elb import norm_dns
from exposure_scout.models import DnsRecord, Finding, Inventory, Target

ELB_RE = re.compile(r"\.elb\.amazonaws\.com(\.cn)?$|\.elb\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$")
CF_RE = re.compile(r"\.cloudfront\.net$")
S3_WEBSITE_RE = re.compile(r"^(?P<bucket>.+)\.s3-website[.-](?P<region>[a-z0-9-]+)\.amazonaws\.com(\.cn)?$")
S3_RE = re.compile(r"^(?P<bucket>.+)\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com(\.cn)?$")
EB_RE = re.compile(r"\.elasticbeanstalk\.com(\.cn)?$")
APIGW_RE = re.compile(r"\.execute-api\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$")
LAMBDA_RE = re.compile(r"\.lambda-url\.[a-z0-9-]+\.on\.aws$")

DANGLING_KINDS = {"elb", "cloudfront", "s3-website", "beanstalk", "ip"}


def _ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def classify_target(value: str) -> tuple[str, str]:
    """Return (kind, normalized target).

    kind is one of elb, cloudfront, s3-website, s3, beanstalk, apigateway, lambda, ip, other.
    """
    ip = _ip(value)
    if ip:
        return "ip", ip
    name = norm_dns(value)
    if ELB_RE.search(name):
        return "elb", name
    if CF_RE.search(name):
        return "cloudfront", name
    if S3_WEBSITE_RE.match(name):
        return "s3-website", name
    if EB_RE.search(name):
        return "beanstalk", name
    if APIGW_RE.search(name):
        return "apigateway", name
    if LAMBDA_RE.search(name):
        return "lambda", name
    if S3_RE.match(name):
        return "s3", name
    return "other", name


def _exists(kind: str, value: str, inv: Inventory) -> tuple[bool | None, str]:
    """Return (exists, resource label). exists is None when evidence is incomplete."""
    if kind == "ip":
        if value in inv.ips:
            return True, inv.ips[value]
        return (None if "ip" in inv.incomplete else False), ""
    if value in inv.dns_names:
        return True, inv.dns_names[value]
    if kind == "s3-website":
        m = S3_WEBSITE_RE.match(value)
        bucket = m.group("bucket").lower() if m else ""
        if bucket in inv.buckets:
            return True, f"s3:{bucket}"
        return (None if "s3" in inv.incomplete else False), ""
    if kind == "beanstalk":
        if value in inv.beanstalk:
            return True, inv.dns_names.get(value, "elasticbeanstalk")
        return (None if "beanstalk" in inv.incomplete else False), ""
    category = {"elb": "elb", "cloudfront": "cloudfront", "s3": "s3"}.get(kind)
    if category is None:
        return True, ""  # not a target type checked for dangling
    return (None if category in inv.incomplete else False), ""


def analyze_dns(records: list[DnsRecord], inventory: Inventory, findings: list[Finding]) -> list[Finding]:
    """Attach DNS names to findings and return dangling-DNS findings.

    A record is dangling when it points at an ELB, CloudFront, S3 website,
    Elastic Beanstalk or IP target that does not exist in any scanned account.
    If the inventory for that target type is incomplete (a collector failed),
    the record is reported as dangling-dns-unverified instead.
    """
    host_index: dict[str, list[Finding]] = {}
    for f in findings:
        for h in f.hosts:
            host_index.setdefault(h if _ip(h) else norm_dns(h), []).append(f)

    dangling: list[Finding] = []
    for rec in records:
        kind_suffix = f"{rec.type}{' alias' if rec.alias else ''}"
        entry = f"{rec.name} ({kind_suffix})"
        for value in rec.values:
            kind, norm = classify_target(value)
            exists, label = _exists(kind, norm, inventory)
            if exists:
                matched = list(host_index.get(norm, []))
                if not matched and label.startswith("s3:"):
                    bucket = label.split(":", 1)[1]
                    matched = [f for f in findings if f.service == "s3" and f.resource_id == bucket]
                if not matched and label:
                    # Resource exists but is not itself a finding (for example an
                    # internal LB). Nothing to annotate.
                    pass
                for f in matched:
                    if entry not in f.dns_records:
                        f.dns_records.append(entry)
                continue
            if kind not in DANGLING_KINDS:
                continue
            unverified = exists is None
            dangling.append(
                Finding(
                    account_id=rec.account_id,
                    account_name=rec.account_name,
                    region="global",
                    service="route53",
                    resource_type="dangling-dns-unverified" if unverified else "dangling-dns",
                    resource_id=f"{rec.name}/{rec.type}",
                    targets=[Target(host=rec.name, ports=[80, 443], tls_ports=[443], http_ports=[80])],
                    exposure=(
                        f"DNS record points at {kind} target {value} that was not found in the "
                        "scanned accounts"
                        + (
                            "; inventory incomplete, so this is unverified"
                            if unverified
                            else " (possible subdomain takeover if the target can be re-registered)"
                        )
                    ),
                    details={
                        "zone": rec.zone_name,
                        "zone_id": rec.zone_id,
                        "record_type": rec.type,
                        "alias": rec.alias,
                        "target": value,
                        "target_kind": kind,
                        "verified": not unverified,
                    },
                    dns_records=[entry],
                )
            )
    return dangling
