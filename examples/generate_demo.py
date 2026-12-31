"""Generate the mocked demo outputs in examples/.

Runs exposure-scout against a moto-simulated three-account AWS Organization. No real AWS
account is contacted. Reachability confirmation is enabled but every network primitive
(DNS, TCP, TLS, HTTP) is replaced by a deterministic fake, so no packets are sent.

Usage: python examples/generate_demo.py
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path
from typing import Any

os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SESSION_TOKEN="testing",
    AWS_DEFAULT_REGION="us-east-1",
)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from exposure_scout.aws import Account, base_session, list_organization_accounts  # noqa: E402
from exposure_scout.confirm import ConfirmOptions, Network  # noqa: E402
from exposure_scout.outputs import render  # noqa: E402
from exposure_scout.scanner import ScanConfig, scan  # noqa: E402

HERE = Path(__file__).resolve().parent
REGIONS = ["us-east-1", "eu-west-1"]


def assume(account_id: str) -> boto3.Session:
    c = boto3.client("sts", region_name="us-east-1").assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/ExposureAuditRole", RoleSessionName="demo-setup"
    )["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name="us-east-1",
    )


def tags(**kw: str) -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in kw.items()]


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


def lambda_role(s: boto3.Session) -> str:
    iam = s.client("iam")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    return iam.create_role(RoleName="lambda-exec", AssumeRolePolicyDocument=json.dumps(doc))["Role"]["Arn"]


def build_prod(s: boto3.Session) -> dict[str, str]:
    ec2 = s.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24")["Subnet"]["SubnetId"]
    web_sg = ec2.create_security_group(GroupName="web-tier", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=web_sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        ],
    )
    bastion_sg = ec2.create_security_group(GroupName="legacy-bastion", Description="ssh", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=bastion_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    ec2.run_instances(
        ImageId="ami-0abcdef1234567890",
        MinCount=1,
        MaxCount=1,
        SecurityGroupIds=[bastion_sg],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": tags(Name="legacy-bastion", app="bastion", owner="infra", environment="prod"),
            }
        ],
    )
    elbv2 = s.client("elbv2", region_name="us-east-1")
    alb = elbv2.create_load_balancer(
        Name="shop-alb",
        Subnets=[subnet],
        Scheme="internet-facing",
        SecurityGroups=[web_sg],
        Tags=tags(app="shop", team="commerce", environment="prod"),
    )["LoadBalancers"][0]
    elbv2.create_listener(
        LoadBalancerArn=alb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}],
    )
    elbv2.create_load_balancer(Name="internal-api", Subnets=[subnet], Scheme="internal")
    nlb = elbv2.create_load_balancer(
        Name="payments-nlb",
        Subnets=[subnet],
        Scheme="internet-facing",
        Type="network",
        Tags=tags(app="payments", team="payments", environment="prod"),
    )["LoadBalancers"][0]
    elbv2.create_listener(
        LoadBalancerArn=nlb["LoadBalancerArn"],
        Protocol="TCP",
        Port=8443,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}],
    )
    ag = s.client("apigateway", region_name="us-east-1")
    ag.create_rest_api(
        name="orders-api",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"app": "orders", "team": "commerce"},
    )
    ag.create_rest_api(name="internal-admin", endpointConfiguration={"types": ["PRIVATE"]})
    s.client("apigatewayv2", region_name="us-east-1").create_api(
        Name="events-ws", ProtocolType="WEBSOCKET", Tags={"app": "events", "team": "platform"}
    )
    role = lambda_role(s)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "def handler(e, c):\n    return 1\n")
    lam = s.client("lambda", region_name="us-east-1")
    for name, auth, t in (
        ("webhook-receiver", "NONE", tags(app="webhooks", owner="integrations")),
        ("report-export", "AWS_IAM", tags(app="reports", owner="finance")),
    ):
        lam.create_function(
            FunctionName=name,
            Runtime="python3.12",
            Role=role,
            Handler="app.handler",
            Code={"ZipFile": buf.getvalue()},
            Tags={x["Key"]: x["Value"] for x in t},
        )
        lam.create_function_url_config(FunctionName=name, AuthType=auth)
    rds = s.client("rds", region_name="us-east-1")
    rds.create_db_instance(
        DBInstanceIdentifier="legacy-reporting",
        Engine="mysql",
        DBInstanceClass="db.t3.medium",
        AllocatedStorage=50,
        MasterUsername="admin",
        MasterUserPassword="ExamplePassword123",
        PubliclyAccessible=True,
        Tags=tags(app="reporting", team="analytics"),
    )
    rds.create_db_instance(
        DBInstanceIdentifier="core-ledger",
        Engine="postgres",
        DBInstanceClass="db.r6g.large",
        AllocatedStorage=100,
        MasterUsername="admin",
        MasterUserPassword="ExamplePassword123",
        PubliclyAccessible=False,
    )
    s.client("eks", region_name="us-east-1").create_cluster(
        name="prod-cluster",
        roleArn=role,
        resourcesVpcConfig={"subnetIds": [subnet], "endpointPublicAccess": True},
        tags={"app": "platform", "team": "platform"},
    )
    s3 = s.client("s3")
    s3.create_bucket(Bucket="example-prod-assets")
    s3.put_bucket_policy(Bucket="example-prod-assets", Policy=public_policy("example-prod-assets"))
    s3.put_bucket_tagging(Bucket="example-prod-assets", Tagging={"TagSet": tags(app="shop", team="commerce")})
    s3.create_bucket(Bucket="example-prod-backups")
    s.client("cloudfront").create_distribution(
        DistributionConfig={
            "CallerReference": "demo",
            "Comment": "shop cdn",
            "Enabled": True,
            "Aliases": {"Quantity": 1, "Items": ["www.example.com"]},
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "alb",
                        "DomainName": alb["DNSName"],
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                        },
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "alb",
                "ViewerProtocolPolicy": "redirect-to-https",
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "MinTTL": 0,
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
        }
    )
    return {"alb": alb["DNSName"], "nlb": nlb["DNSName"]}


def build_dev(s: boto3.Session) -> None:
    ec2 = s.client("ec2", region_name="eu-west-1")
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="dev-db", Description="db", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    ec2.run_instances(
        ImageId="ami-0abcdef1234567890",
        MinCount=1,
        MaxCount=1,
        SecurityGroupIds=[sg],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": tags(Name="dev-postgres", app="sandbox", owner="dev", environment="dev"),
            }
        ],
    )
    ec2.allocate_address(Domain="vpc")
    s.client("rds", region_name="eu-west-1").create_db_instance(
        DBInstanceIdentifier="dev-db",
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="admin",
        MasterUserPassword="ExamplePassword123",
        PubliclyAccessible=True,
        Tags=tags(app="sandbox", environment="dev"),
    )
    s.client("opensearch", region_name="eu-west-1").create_domain(DomainName="dev-search")
    s.client("eks", region_name="eu-west-1").create_cluster(
        name="dev-cluster",
        roleArn="arn:aws:iam::000000000000:role/eks",
        resourcesVpcConfig={
            "subnetIds": ["subnet-12345678"],
            "endpointPublicAccess": True,
            "publicAccessCidrs": ["198.51.100.0/24"],
        },
        tags={"environment": "dev"},
    )
    s.client("elb", region_name="eu-west-1").create_load_balancer(
        LoadBalancerName="dev-classic",
        Listeners=[
            {
                "Protocol": "HTTP",
                "LoadBalancerPort": 80,
                "InstanceProtocol": "HTTP",
                "InstancePort": 8080,
            }
        ],
        AvailabilityZones=["eu-west-1a"],
    )
    s3 = s.client("s3")
    s3.create_bucket(
        Bucket="example-dev-public-acl",
        CreateBucketConfiguration={"LocationConstraint": "eu-west-1"},
    )
    s3.put_bucket_acl(Bucket="example-dev-public-acl", ACL="public-read")


def build_dns(s: boto3.Session, prod: dict[str, str], cdn_domain: str) -> None:
    r53 = s.client("route53")
    zone = r53.create_hosted_zone(Name="example.com", CallerReference="demo")["HostedZone"]["Id"]

    def alias(name: str, target: str, zone_id: str) -> dict[str, Any]:
        return {
            "Action": "CREATE",
            "ResourceRecordSet": {
                "Name": name,
                "Type": "A",
                "AliasTarget": {
                    "HostedZoneId": zone_id,
                    "DNSName": target,
                    "EvaluateTargetHealth": False,
                },
            },
        }

    def cname(name: str, target: str) -> dict[str, Any]:
        return {
            "Action": "CREATE",
            "ResourceRecordSet": {
                "Name": name,
                "Type": "CNAME",
                "TTL": 300,
                "ResourceRecords": [{"Value": target}],
            },
        }

    changes = [
        alias("shop.example.com", prod["alb"], "Z35SXDOTRQ7X7K"),
        alias("www.example.com", cdn_domain, "Z2FDTNDATAQYW2"),
        cname("old-portal.example.com", "portal-lb-1234567890.us-east-1.elb.amazonaws.com"),
        cname("legacy-cdn.example.com", "d111111abcdef8.cloudfront.net"),
        cname("assets-old.example.com", "example-retired-assets.s3-website-us-east-1.amazonaws.com"),
        cname("blog.example.com", "examplecorp.wordpress.com"),
    ]
    r53.change_resource_record_sets(HostedZoneId=zone, ChangeBatch={"Changes": changes})


def fake_network() -> Network:
    """Deterministic stand-in for the network. Sends nothing."""

    def resolve(host: str) -> list[str]:
        if host.startswith(("old-portal", "legacy-cdn", "assets-old")):
            return []
        return ["203.0.113." + str(10 + (sum(map(ord, host)) % 200))]

    def tcp(ip: str, port: int, timeout: float) -> tuple[str, str]:
        last = int(ip.rsplit(".", 1)[1])
        if port in (22, 3306, 5432):
            return "timeout", "timed out"
        if last % 7 == 0:
            return "refused", "connection refused"
        return "open", ""

    def tls(ip: str, host: str, port: int, timeout: float) -> dict[str, Any]:
        return {
            "tls_version": "TLSv1.3",
            "subject": f"CN={host}",
            "issuer": "CN=Example CA",
            "sans": [host],
            "not_after": "2027-06-30T00:00:00+00:00",
            "expired": False,
        }

    def http(ip: str, host: str, port: int, use_tls: bool, timeout: float, ua: str) -> dict[str, Any]:
        if port == 80 and not use_tls:
            return {"method": "HEAD", "status": 301, "server": "awselb/2.0", "location": f"https://{host}/"}
        return {"method": "HEAD", "status": 200, "server": "example", "location": None}

    return Network(resolve=resolve, tcp_connect=tcp, tls_handshake=tls, http_request=http)


def main() -> None:
    with mock_aws():
        org = boto3.client("organizations", region_name="us-east-1")
        org.create_organization(FeatureSet="ALL")
        ids = {}
        for name in ("prod", "dev"):
            status = org.create_account(Email=f"{name}@example.com", AccountName=name)
            ids[name] = status["CreateAccountStatus"]["AccountId"]
        prod_session = assume(ids["prod"])
        prod = build_prod(prod_session)
        build_dev(assume(ids["dev"]))
        cdn = prod_session.client("cloudfront").list_distributions()["DistributionList"]["Items"][0]["DomainName"]
        build_dns(prod_session, prod, cdn)

        accounts: list[Account] = list_organization_accounts(base_session())
        cfg = ScanConfig(
            accounts=accounts,
            regions=REGIONS,
            confirm=True,
            confirm_options=ConfirmOptions(rate=0),
            network=fake_network(),
            mocked=True,
        )
        result = scan(base_session(), cfg)

    banner = (
        "MOCKED EXAMPLE DATA - generated by examples/generate_demo.py against a moto-simulated "
        "AWS Organization. Account IDs, resources, DNS names and confirmation results are "
        "fictitious; confirmation used a fake network and sent no traffic.\n"
    )
    (HERE / "demo-report.md").write_text(render(result, "markdown"), encoding="utf-8")
    (HERE / "demo-report.json").write_text(render(result, "json"), encoding="utf-8")
    (HERE / "demo-report.csv").write_text(render(result, "csv"), encoding="utf-8")
    sarif = json.loads(render(result, "sarif"))
    sarif["runs"][0]["properties"]["note"] = banner.strip()
    (HERE / "demo-report.sarif").write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    print(render(result, "markdown"))


if __name__ == "__main__":
    main()
