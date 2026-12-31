"""DNS mapping and dangling-DNS detection."""

from __future__ import annotations

from exposure_scout.dns import analyze_dns, classify_target
from exposure_scout.models import DnsRecord, Finding, Inventory, Target


def rec(name: str, rtype: str, values: list[str], alias: bool = False) -> DnsRecord:
    return DnsRecord("123456789012", "master", "Z1", "example.com", name, rtype, values, alias)


def finding(host: str, service: str = "elb", rid: str = "alb") -> Finding:
    return Finding("123456789012", "master", "us-east-1", service, "x", rid, targets=[Target(host=host)])


def test_classify_target_kinds() -> None:
    assert classify_target("dualstack.my-alb-123.us-east-1.elb.amazonaws.com.")[0] == "elb"
    assert classify_target("classic-123456.us-east-1.elb.amazonaws.com")[0] == "elb"
    assert classify_target("d111.cloudfront.net")[0] == "cloudfront"
    assert classify_target("my-bucket.s3-website-us-east-1.amazonaws.com")[0] == "s3-website"
    assert classify_target("my-bucket.s3-website.us-east-1.amazonaws.com")[0] == "s3-website"
    assert classify_target("myenv.us-east-1.elasticbeanstalk.com")[0] == "beanstalk"
    assert classify_target("192.0.2.10") == ("ip", "192.0.2.10")
    assert classify_target("abc.execute-api.us-east-1.amazonaws.com")[0] == "apigateway"
    assert classify_target("www.example.org")[0] == "other"


def test_record_mapped_to_existing_resource() -> None:
    alb = finding("my-alb-123.us-east-1.elb.amazonaws.com")
    inv = Inventory(dns_names={"my-alb-123.us-east-1.elb.amazonaws.com": "elb:alb"})
    out = analyze_dns(
        [rec("app.example.com", "A", ["dualstack.my-alb-123.us-east-1.elb.amazonaws.com."], alias=True)],
        inv,
        [alb],
    )
    assert out == []
    assert alb.dns_records == ["app.example.com (A alias)"]


def test_dangling_records_for_each_target_kind() -> None:
    inv = Inventory(
        buckets={"live-bucket"}, ips={"192.0.2.1": "ec2:i-1"}, beanstalk={"live.us-east-1.elasticbeanstalk.com"}
    )
    records = [
        rec("old-lb.example.com", "CNAME", ["gone-1.us-east-1.elb.amazonaws.com"]),
        rec("old-cdn.example.com", "CNAME", ["d999.cloudfront.net"]),
        rec("old-site.example.com", "A", ["deleted-bucket.s3-website-us-east-1.amazonaws.com"], alias=True),
        rec("live-site.example.com", "A", ["live-bucket.s3-website-us-east-1.amazonaws.com"], alias=True),
        rec("old-eb.example.com", "CNAME", ["gone.us-east-1.elasticbeanstalk.com"]),
        rec("live-eb.example.com", "CNAME", ["live.us-east-1.elasticbeanstalk.com"]),
        rec("old-ip.example.com", "A", ["192.0.2.99"]),
        rec("live-ip.example.com", "A", ["192.0.2.1"]),
        rec("external.example.com", "CNAME", ["somewhere.example.org"]),
    ]
    out = analyze_dns(records, inv, [])
    dangling = sorted(f.resource_id for f in out)
    assert dangling == [
        "old-cdn.example.com/CNAME",
        "old-eb.example.com/CNAME",
        "old-ip.example.com/A",
        "old-lb.example.com/CNAME",
        "old-site.example.com/A",
    ]
    assert all(f.resource_type == "dangling-dns" for f in out)
    assert all(f.details["verified"] for f in out)


def test_incomplete_inventory_marks_unverified() -> None:
    inv = Inventory(incomplete={"elb"})
    out = analyze_dns([rec("x.example.com", "CNAME", ["gone.us-east-1.elb.amazonaws.com"])], inv, [])
    assert len(out) == 1
    assert out[0].resource_type == "dangling-dns-unverified"
    assert out[0].details["verified"] is False
    # Other kinds are unaffected by an ELB inventory failure.
    out2 = analyze_dns([rec("y.example.com", "CNAME", ["d1.cloudfront.net"])], inv, [])
    assert out2[0].resource_type == "dangling-dns"


def test_s3_rest_endpoint_target_not_flagged_when_bucket_exists() -> None:
    inv = Inventory(buckets={"assets"})
    out = analyze_dns([rec("a.example.com", "CNAME", ["assets.s3.us-east-1.amazonaws.com"])], inv, [])
    assert out == []
