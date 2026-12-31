"""EC2 instances with public IPs, Elastic IPs, and security groups open to the world."""

from __future__ import annotations

from typing import Any

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, target
from exposure_scout.collectors.elb import norm_dns, open_rules
from exposure_scout.models import Finding
from exposure_scout.ownership import normalize_tags

SENSITIVE_PORTS = {
    22,
    23,
    445,
    1433,
    1521,
    2375,
    2379,
    3306,
    3389,
    5432,
    5439,
    5601,
    6379,
    9200,
    11211,
    27017,
}
TLS_HINT_PORTS = {443, 8443, 993, 995, 465, 636}
HTTP_HINT_PORTS = {80, 8080, 8000, 3000}


def rule_ports(rule: dict[str, Any]) -> list[int]:
    """Ports represented by a rule: the single port, or notable ports inside a range."""
    proto = rule.get("protocol")
    start, end = rule.get("from_port"), rule.get("to_port")
    if proto == "-1" or start is None or end is None:
        return []
    if start == end:
        return [int(start)]
    span = set(range(int(start), int(end) + 1)) if end - start <= 1024 else set()
    picks = sorted(span & (SENSITIVE_PORTS | TLS_HINT_PORTS | HTTP_HINT_PORTS))
    return picks or [int(start), int(end)]


def classify_ports(ports: list[int]) -> tuple[list[int], list[int]]:
    tls = [p for p in ports if p in TLS_HINT_PORTS]
    http = [p for p in ports if p in HTTP_HINT_PORTS]
    return tls, http


class Ec2Collector(Collector):
    name = "ec2"
    scope = "regional"
    inventory_categories = ("ip",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        ec2 = ctx.client("ec2")
        findings: list[Finding] = []
        groups: dict[str, dict[str, Any]] = {}
        try:
            for sg in paginate(ec2, "describe_security_groups", "SecurityGroups"):
                groups[sg["GroupId"]] = sg
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "ec2:DescribeSecurityGroups", exc)

        attached: dict[str, list[str]] = {}
        instances_ok = True
        try:
            reservations = paginate(ec2, "describe_instances", "Reservations")
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "ec2:DescribeInstances", exc)
            reservations = []
            instances_ok = False
        for res in reservations:
            for inst in res.get("Instances", []):
                if inst.get("State", {}).get("Name") == "terminated":
                    continue
                iid = inst["InstanceId"]
                sg_ids = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
                for gid in sg_ids:
                    attached.setdefault(gid, []).append(iid)
                public_ips: set[str] = set()
                if inst.get("PublicIpAddress"):
                    public_ips.add(inst["PublicIpAddress"])
                public_dns = inst.get("PublicDnsName") or ""
                ipv6: set[str] = set()
                for eni in inst.get("NetworkInterfaces", []):
                    assoc = eni.get("Association") or {}
                    if assoc.get("PublicIp"):
                        public_ips.add(assoc["PublicIp"])
                    for a6 in eni.get("Ipv6Addresses", []) or []:
                        if a6.get("Ipv6Address"):
                            ipv6.add(a6["Ipv6Address"])
                label = f"ec2:{iid} ({ctx.account_id}/{ctx.region})"
                for ip in public_ips | ipv6:
                    ctx.inventory.ips[ip] = label
                if public_dns:
                    ctx.inventory.dns_names[norm_dns(public_dns)] = label
                if not public_ips and not ipv6:
                    continue
                rules = [r for gid in sg_ids if gid in groups for r in open_rules(groups[gid])]
                ports = sorted({p for r in rules for p in rule_ports(r)})
                tls, http = classify_ports(ports)
                tags = normalize_tags(inst.get("Tags"))
                findings.append(
                    ctx.finding(
                        service="ec2",
                        resource_type="instance",
                        resource_id=iid,
                        arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:instance/{iid}",
                        targets=[target(ip, ports, tls, http) for ip in sorted(public_ips | ipv6)],
                        exposure="EC2 instance with a public IP address",
                        tags=tags,
                        details={
                            "name": tags.get("Name", ""),
                            "public_ips": sorted(public_ips),
                            "ipv6_addresses": sorted(ipv6),
                            "public_dns": public_dns,
                            "state": inst.get("State", {}).get("Name"),
                            "security_groups": sg_ids,
                            "security_group_rules_open_to_world": rules,
                            "open_to_world": bool(rules),
                        },
                    )
                )

        eip_ok = True
        try:
            addresses = ec2.describe_addresses()["Addresses"]
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "ec2:DescribeAddresses", exc)
            addresses = []
            eip_ok = False
        instance_ips = {h for f in findings for h in f.hosts}
        for addr in addresses:
            ip = addr.get("PublicIp")
            if not ip:
                continue
            owner = addr.get("InstanceId") or addr.get("NetworkInterfaceId") or "unassociated"
            ctx.inventory.ips[ip] = f"eip:{owner} ({ctx.account_id}/{ctx.region})"
            if ip in instance_ips:
                for f in findings:
                    if ip in f.hosts:
                        f.details.setdefault("elastic_ips", []).append(ip)
                continue
            findings.append(
                ctx.finding(
                    service="ec2",
                    resource_type="elastic-ip",
                    resource_id=addr.get("AllocationId", ip),
                    targets=[target(ip)],
                    exposure=(
                        "Elastic IP not associated with an instance"
                        if owner == "unassociated"
                        else f"Elastic IP associated with {owner}"
                    ),
                    tags=normalize_tags(addr.get("Tags")),
                    details={
                        "public_ip": ip,
                        "instance_id": addr.get("InstanceId"),
                        "network_interface_id": addr.get("NetworkInterfaceId"),
                        "association_id": addr.get("AssociationId"),
                    },
                )
            )

        for gid, sg in groups.items():
            rules = open_rules(sg)
            if not rules:
                continue
            ports = sorted({p for r in rules for p in rule_ports(r)})
            findings.append(
                ctx.finding(
                    service="ec2",
                    resource_type="security-group",
                    resource_id=gid,
                    arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:security-group/{gid}",
                    targets=[],
                    exposure="security group allows inbound traffic from 0.0.0.0/0 or ::/0",
                    tags=normalize_tags(sg.get("Tags")),
                    details={
                        "group_name": sg.get("GroupName"),
                        "vpc_id": sg.get("VpcId"),
                        "rules_open_to_world": rules,
                        "ports": ports,
                        "all_traffic": any(r.get("protocol") == "-1" for r in rules),
                        "attached_instances": sorted(set(attached.get(gid, []))),
                    },
                )
            )
        if not (instances_ok and eip_ok):
            ctx.inventory.incomplete.add("ip")
        return findings
