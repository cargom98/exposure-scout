"""One test group per service collector, all against moto."""

from __future__ import annotations

import contextlib
import json

from conftest import client, make_ctx, make_function, make_lambda_role, make_vpc, public_policy
from exposure_scout.collectors.apigateway import ApiGatewayCollector
from exposure_scout.collectors.beanstalk import BeanstalkCollector
from exposure_scout.collectors.cloudfront import CloudFrontCollector
from exposure_scout.collectors.ec2 import Ec2Collector
from exposure_scout.collectors.eks import EksCollector
from exposure_scout.collectors.elb import ElbCollector
from exposure_scout.collectors.lambda_urls import LambdaUrlCollector
from exposure_scout.collectors.opensearch import OpenSearchCollector
from exposure_scout.collectors.rds import RdsCollector
from exposure_scout.collectors.route53 import Route53Collector
from exposure_scout.collectors.s3 import S3Collector, effective_pab, is_public


def test_elb_internet_facing_with_listeners_and_internal_excluded(aws: None) -> None:
    _, subnet = make_vpc()
    ec2 = client("ec2")
    sg = ec2.create_security_group(GroupName="lb", Description="d", VpcId=ec2.describe_vpcs()["Vpcs"][-1]["VpcId"])[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    elbv2 = client("elbv2")
    alb = elbv2.create_load_balancer(
        Name="public-alb",
        Subnets=[subnet],
        Scheme="internet-facing",
        SecurityGroups=[sg],
        Tags=[{"Key": "Owner", "Value": "platform"}],
    )["LoadBalancers"][0]
    elbv2.create_listener(
        LoadBalancerArn=alb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=443,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}],
    )
    elbv2.create_load_balancer(Name="internal-alb", Subnets=[subnet], Scheme="internal")
    client("elb").create_load_balancer(
        LoadBalancerName="classic",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstanceProtocol": "HTTP", "InstancePort": 80}],
        AvailabilityZones=["us-east-1a"],
    )
    ctx = make_ctx()
    findings = ElbCollector().collect(ctx)
    ids = {f.resource_id: f for f in findings}
    assert set(ids) == {"public-alb", "classic"}
    alb_f = ids["public-alb"]
    assert alb_f.targets[0].host == alb["DNSName"]
    assert alb_f.targets[0].ports == [443]
    assert alb_f.targets[0].http_ports == [443]
    assert alb_f.tags == {"Owner": "platform"}
    assert alb_f.details["security_group_rules_open_to_world"][0]["from_port"] == 443
    assert ids["classic"].resource_type == "classic-load-balancer"
    assert ids["classic"].targets[0].http_ports == [80]
    # Internal LB still exists, so it is in the inventory for dangling checks.
    assert any("internal-alb" in label for label in ctx.inventory.dns_names.values())


def test_apigateway_excludes_private_rest_apis(aws: None) -> None:
    ag = client("apigateway")
    ag.create_rest_api(name="public", endpointConfiguration={"types": ["REGIONAL"]}, tags={"team": "api"})
    ag.create_rest_api(name="private", endpointConfiguration={"types": ["PRIVATE"]})
    v2 = client("apigatewayv2")
    v2.create_api(Name="http", ProtocolType="HTTP")
    v2.create_api(Name="ws", ProtocolType="WEBSOCKET")
    findings = ApiGatewayCollector().collect(make_ctx())
    names = {f.details["name"] for f in findings}
    assert names == {"public", "http", "ws"}
    rest = next(f for f in findings if f.details["name"] == "public")
    assert rest.tags == {"team": "api"}
    assert rest.targets[0].host.endswith(".execute-api.us-east-1.amazonaws.com")
    assert {f.resource_type for f in findings} == {"rest-api", "http-api", "websocket-api"}


def test_cloudfront_distribution_and_origins(aws: None) -> None:
    cf = client("cloudfront")
    cfg = {
        "CallerReference": "x",
        "Comment": "c",
        "Enabled": True,
        "Aliases": {"Quantity": 1, "Items": ["www.example.com"]},
        "Origins": {
            "Quantity": 1,
            "Items": [{"Id": "o1", "DomainName": "b.s3.amazonaws.com", "S3OriginConfig": {"OriginAccessIdentity": ""}}],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "o1",
            "ViewerProtocolPolicy": "allow-all",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
            "TrustedSigners": {"Enabled": False, "Quantity": 0},
        },
    }
    dist = cf.create_distribution(DistributionConfig=cfg)["Distribution"]
    ctx = make_ctx()
    findings = CloudFrontCollector().collect(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.region == "global"
    assert f.targets[0].host == dist["DomainName"]
    assert f.details["origins"][0]["domain_name"] == "b.s3.amazonaws.com"
    assert f.details["aliases"] == ["www.example.com"]
    assert dist["DomainName"] in ctx.inventory.dns_names


def test_lambda_function_urls_flag_auth_none(aws: None) -> None:
    make_function("open-fn", "NONE")
    make_function("iam-fn", "AWS_IAM")
    make_function("no-url", None)
    findings = LambdaUrlCollector().collect(make_ctx())
    by_id = {f.resource_id: f for f in findings}
    assert set(by_id) == {"open-fn", "iam-fn"}
    assert "AuthType NONE" in by_id["open-fn"].exposure
    assert by_id["iam-fn"].details["auth_type"] == "AWS_IAM"
    assert by_id["open-fn"].targets[0].host.endswith(".lambda-url.us-east-1.on.aws")


def test_ec2_public_instances_eips_and_open_security_groups(aws: None) -> None:
    vpc, subnet = make_vpc()
    ec2 = client("ec2")
    open_sg = ec2.create_security_group(GroupName="open", Description="d", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=open_sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        ],
    )
    closed_sg = ec2.create_security_group(GroupName="closed", Description="d", VpcId=vpc)["GroupId"]
    inst = ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        SecurityGroupIds=[open_sg],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "app", "Value": "shop"}]}],
    )["Instances"][0]
    ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, SecurityGroupIds=[closed_sg])
    eip = ec2.allocate_address(Domain="vpc")
    ctx = make_ctx()
    findings = Ec2Collector().collect(ctx)
    instances = [f for f in findings if f.resource_type == "instance"]
    assert len(instances) == 2  # default VPC subnet assigns public IPs in moto
    target = next(f for f in instances if f.resource_id == inst["InstanceId"])
    assert target.tags == {"app": "shop"}
    assert target.details["open_to_world"] is True
    assert target.targets[0].ports == [22, 443]
    assert target.targets[0].tls_ports == [443]
    eips = [f for f in findings if f.resource_type == "elastic-ip"]
    assert [f.details["public_ip"] for f in eips] == [eip["PublicIp"]]
    assert "not associated" in eips[0].exposure
    sgs = [f for f in findings if f.resource_type == "security-group"]
    assert [f.resource_id for f in sgs] == [open_sg]
    assert sgs[0].details["attached_instances"] == [inst["InstanceId"]]
    assert eip["PublicIp"] in ctx.inventory.ips


def test_rds_publicly_accessible_only(aws: None) -> None:
    rds = client("rds")
    rds.create_db_instance(
        DBInstanceIdentifier="public-db",
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="u",
        MasterUserPassword="password123",
        PubliclyAccessible=True,
    )
    rds.create_db_instance(
        DBInstanceIdentifier="private-db",
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="u",
        MasterUserPassword="password123",
        PubliclyAccessible=False,
    )
    rds.create_db_cluster(
        DBClusterIdentifier="aurora", Engine="aurora-postgresql", MasterUsername="u", MasterUserPassword="password123"
    )
    with contextlib.suppress(Exception):  # moto versions differ on Aurora instance creation
        rds.create_db_instance(
            DBInstanceIdentifier="aurora-1",
            DBClusterIdentifier="aurora",
            Engine="aurora-postgresql",
            DBInstanceClass="db.r5.large",
            PubliclyAccessible=True,
        )
    ctx = make_ctx()
    findings = RdsCollector().collect(ctx)
    ids = {f.resource_id for f in findings}
    assert "public-db" in ids
    assert "private-db" not in ids
    pub = next(f for f in findings if f.resource_id == "public-db")
    assert pub.targets[0].ports == [5432]
    assert "private-db" in " ".join(ctx.inventory.dns_names) or any("private-db" in k for k in ctx.inventory.dns_names)


def test_eks_public_endpoint_and_cidrs(aws: None) -> None:
    eks = client("eks")
    role = make_lambda_role()
    eks.create_cluster(
        name="open",
        roleArn=role,
        resourcesVpcConfig={"subnetIds": ["subnet-1"], "endpointPublicAccess": True},
    )
    eks.create_cluster(
        name="restricted",
        roleArn=role,
        resourcesVpcConfig={
            "subnetIds": ["subnet-1"],
            "endpointPublicAccess": True,
            "publicAccessCidrs": ["203.0.113.0/24"],
        },
    )
    eks.create_cluster(
        name="private",
        roleArn=role,
        resourcesVpcConfig={"subnetIds": ["subnet-1"], "endpointPublicAccess": False, "endpointPrivateAccess": True},
    )
    findings = {f.resource_id: f for f in EksCollector().collect(make_ctx())}
    assert set(findings) == {"open", "restricted"}
    assert findings["open"].details["open_to_world"] is True
    assert findings["restricted"].details["public_access_cidrs"] == ["203.0.113.0/24"]
    assert findings["restricted"].details["open_to_world"] is False


def test_opensearch_non_vpc_domain(aws: None) -> None:
    os_ = client("opensearch")
    os_.create_domain(DomainName="public-dom")
    findings = OpenSearchCollector().collect(make_ctx())
    assert [f.resource_id for f in findings] == ["public-dom"]
    assert findings[0].targets[0].host == "public-dom.us-east-1.es.amazonaws.com"


def test_s3_public_policy_and_block_public_access(aws: None) -> None:
    s3 = client("s3")
    s3.create_bucket(Bucket="public-by-policy")
    s3.put_bucket_policy(Bucket="public-by-policy", Policy=public_policy("public-by-policy"))
    s3.create_bucket(Bucket="private-bucket")
    s3.create_bucket(Bucket="public-acl-bucket")
    s3.put_bucket_acl(Bucket="public-acl-bucket", ACL="public-read")
    ctx = make_ctx()
    findings = {f.resource_id: f for f in S3Collector().collect(ctx)}
    assert set(findings) == {"public-by-policy", "public-acl-bucket"}
    assert "bucket policy" in findings["public-by-policy"].exposure
    assert "bucket ACL" in findings["public-acl-bucket"].exposure
    assert "private-bucket" in ctx.inventory.buckets

    # Bucket-level Block Public Access hides the public policy.
    s3.put_public_access_block(
        Bucket="public-by-policy",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    findings = {f.resource_id for f in S3Collector().collect(make_ctx())}
    assert "public-by-policy" not in findings

    # Account-level Block Public Access hides the public ACL too.
    client("s3control").put_public_access_block(
        AccountId="123456789012",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    assert S3Collector().collect(make_ctx()) == []


def test_s3_public_logic_unit() -> None:
    none = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    assert is_public(True, False, effective_pab(none, none)) == (True, ["bucket policy grants public access"])
    restricted = dict(none, RestrictPublicBuckets=True)
    assert is_public(True, False, effective_pab(restricted, None))[0] is False
    ignore = dict(none, IgnorePublicAcls=True)
    assert is_public(False, True, effective_pab(None, ignore))[0] is False
    assert is_public(False, True, effective_pab(restricted, None))[0] is True
    assert effective_pab(restricted, none)["RestrictPublicBuckets"] is True


def test_route53_collects_public_records_only(aws: None) -> None:
    r53 = client("route53")
    zone = r53.create_hosted_zone(Name="example.com", CallerReference="1")["HostedZone"]["Id"]
    r53.change_resource_record_sets(
        HostedZoneId=zone,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "a.example.com",
                        "Type": "A",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": "192.0.2.1"}],
                    },
                },
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "t.example.com",
                        "Type": "TXT",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": '"x"'}],
                    },
                },
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "c.example.com",
                        "Type": "CNAME",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": "a.example.com"}],
                    },
                },
            ]
        },
    )
    vpc, _ = make_vpc()
    r53.create_hosted_zone(
        Name="internal.example",
        CallerReference="2",
        VPC={"VPCRegion": "us-east-1", "VPCId": vpc},
    )
    ctx = make_ctx()
    assert Route53Collector().collect(ctx) == []
    names = sorted((r.name, r.type) for r in ctx.dns_records)
    assert names == [("a.example.com", "A"), ("c.example.com", "CNAME")]
    assert all(r.zone_name == "example.com" for r in ctx.dns_records)


def test_beanstalk_inventory_only(aws: None) -> None:
    ctx = make_ctx()
    assert BeanstalkCollector().collect(ctx) == []
    assert ctx.errors == []


def test_collector_records_access_denied(aws: None, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from botocore.exceptions import ClientError

    ctx = make_ctx()

    def denied(*args: object, **kwargs: object) -> None:
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "DescribeDBInstances")

    monkeypatch.setattr(
        ctx,
        "client",
        lambda *a, **k: type(
            "C", (), {"can_paginate": lambda s, o: False, "describe_db_instances": staticmethod(denied)}
        )(),
    )
    assert RdsCollector().collect(ctx) == []
    assert ctx.errors[0].code == "AccessDenied"
    assert "rds" in ctx.inventory.incomplete
    json.dumps([e.to_dict() for e in ctx.errors])
