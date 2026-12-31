"""Internet-facing Application, Network, Gateway and Classic load balancers."""

from __future__ import annotations

from typing import Any

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.models import Finding

TLS_PROTOCOLS = {"HTTPS", "TLS"}
HTTP_PROTOCOLS = {"HTTP"}


def norm_dns(name: str) -> str:
    name = name.rstrip(".").lower()
    return name[len("dualstack.") :] if name.startswith("dualstack.") else name


def security_group_ingress(ctx: CollectContext, service: str, group_ids: list[str]) -> list[dict[str, Any]]:
    """Ingress rules of the given security groups that allow 0.0.0.0/0 or ::/0."""
    ec2 = ctx.client("ec2")
    rules: list[dict[str, Any]] = []
    try:
        groups = paginate(ec2, "describe_security_groups", "SecurityGroups", GroupIds=group_ids)
    except Exception as exc:  # noqa: BLE001
        ctx.record_error(service, "ec2:DescribeSecurityGroups", exc)
        return rules
    for sg in groups:
        rules.extend(open_rules(sg))
    return rules


def open_rules(sg: dict[str, Any]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for perm in sg.get("IpPermissions", []):
        worlds = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        worlds += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        if worlds:
            rules.append(
                {
                    "group_id": sg["GroupId"],
                    "protocol": perm.get("IpProtocol"),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "cidrs": worlds,
                }
            )
    return rules


class ElbCollector(Collector):
    name = "elb"
    scope = "regional"
    inventory_categories = ("elb",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        findings: list[Finding] = []
        errors_before = len(ctx.errors)
        try:
            findings.extend(self._v2(ctx))
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "elbv2:DescribeLoadBalancers", exc)
        try:
            findings.extend(self._classic(ctx))
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "elb:DescribeLoadBalancers", exc)
        if len(ctx.errors) > errors_before:
            ctx.inventory.incomplete.add("elb")
        return findings

    def _v2(self, ctx: CollectContext) -> list[Finding]:
        elb = ctx.client("elbv2")
        lbs = paginate(elb, "describe_load_balancers", "LoadBalancers")
        findings: list[Finding] = []
        tags: dict[str, dict[str, str]] = {}
        arns = [lb["LoadBalancerArn"] for lb in lbs]
        for i in range(0, len(arns), 20):
            try:
                for desc in elb.describe_tags(ResourceArns=arns[i : i + 20])["TagDescriptions"]:
                    tags[desc["ResourceArn"]] = {t["Key"]: t.get("Value", "") for t in desc.get("Tags", [])}
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, "elbv2:DescribeTags", exc)
        # Inventory: every LB DNS name, including internal ones (they still exist).
        for lb in lbs:
            label = f"elb:{lb['LoadBalancerName']} ({ctx.account_id}/{ctx.region})"
            ctx.inventory.dns_names[norm_dns(lb["DNSName"])] = label
        for lb in lbs:
            if lb.get("Scheme") != "internet-facing":
                continue
            listeners: list[dict[str, Any]] = []
            try:
                for ls in paginate(elb, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
                    listeners.append({"port": ls.get("Port"), "protocol": ls.get("Protocol")})
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, "elbv2:DescribeListeners", exc)
            sgs = lb.get("SecurityGroups", [])
            ports = [int(x["port"]) for x in listeners if x.get("port")]
            tls = [int(x["port"]) for x in listeners if x.get("port") and x.get("protocol") in TLS_PROTOCOLS]
            http = [int(x["port"]) for x in listeners if x.get("port") and x.get("protocol") in HTTP_PROTOCOLS]
            lb_type = lb.get("Type", "application")
            findings.append(
                ctx.finding(
                    service="elb",
                    resource_type=f"{lb_type}-load-balancer",
                    resource_id=lb["LoadBalancerName"],
                    arn=lb["LoadBalancerArn"],
                    targets=[target(lb["DNSName"], ports, tls, http)],
                    exposure="internet-facing load balancer",
                    tags=tags.get(lb["LoadBalancerArn"], {}),
                    details={
                        "dns_name": lb["DNSName"],
                        "scheme": lb.get("Scheme"),
                        "type": lb_type,
                        "listeners": listeners,
                        "security_groups": sgs,
                        "security_group_rules_open_to_world": security_group_ingress(ctx, self.name, sgs)
                        if sgs
                        else [],
                        "vpc_id": lb.get("VpcId"),
                    },
                )
            )
        return findings

    def _classic(self, ctx: CollectContext) -> list[Finding]:
        elb = ctx.client("elb")
        lbs = paginate(elb, "describe_load_balancers", "LoadBalancerDescriptions")
        for lb in lbs:
            label = f"clb:{lb['LoadBalancerName']} ({ctx.account_id}/{ctx.region})"
            ctx.inventory.dns_names[norm_dns(lb["DNSName"])] = label
        findings: list[Finding] = []
        for lb in lbs:
            if lb.get("Scheme") != "internet-facing":
                continue
            listeners = [
                {
                    "port": d["Listener"].get("LoadBalancerPort"),
                    "protocol": d["Listener"].get("Protocol"),
                    "instance_port": d["Listener"].get("InstancePort"),
                }
                for d in lb.get("ListenerDescriptions", [])
            ]
            ports = [int(x["port"]) for x in listeners if x.get("port")]
            tls = [
                int(x["port"])
                for x in listeners
                if x.get("port") and str(x.get("protocol", "")).upper() in TLS_PROTOCOLS
            ]
            http = [
                int(x["port"])
                for x in listeners
                if x.get("port") and str(x.get("protocol", "")).upper() in HTTP_PROTOCOLS
            ]
            name = lb["LoadBalancerName"]
            tags = safe_tags(
                ctx,
                self.name,
                "elb:DescribeTags",
                lambda n=name: elb.describe_tags(LoadBalancerNames=[n])["TagDescriptions"][0].get("Tags", []),
            )
            sgs = lb.get("SecurityGroups", [])
            findings.append(
                ctx.finding(
                    service="elb",
                    resource_type="classic-load-balancer",
                    resource_id=name,
                    targets=[target(lb["DNSName"], ports, tls, http)],
                    exposure="internet-facing classic load balancer",
                    tags=tags,
                    details={
                        "dns_name": lb["DNSName"],
                        "scheme": lb.get("Scheme"),
                        "type": "classic",
                        "listeners": listeners,
                        "security_groups": sgs,
                        "security_group_rules_open_to_world": security_group_ingress(ctx, self.name, sgs)
                        if sgs
                        else [],
                        "vpc_id": lb.get("VPCId"),
                    },
                )
            )
        return findings
