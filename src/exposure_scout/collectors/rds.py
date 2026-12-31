"""RDS and Aurora DB instances with PubliclyAccessible=true."""

from __future__ import annotations

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.collectors.elb import norm_dns
from exposure_scout.models import Finding

TLS_ENGINES = ("postgres", "aurora-postgresql")


class RdsCollector(Collector):
    name = "rds"
    scope = "regional"
    inventory_categories = ("rds",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        rds = ctx.client("rds")
        try:
            instances = paginate(rds, "describe_db_instances", "DBInstances")
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "rds:DescribeDBInstances", exc)
            ctx.inventory.incomplete.add("rds")
            return []
        findings: list[Finding] = []
        for db in instances:
            endpoint = db.get("Endpoint") or {}
            host = endpoint.get("Address", "")
            if host:
                ctx.inventory.dns_names[norm_dns(host)] = (
                    f"rds:{db['DBInstanceIdentifier']} ({ctx.account_id}/{ctx.region})"
                )
            if not db.get("PubliclyAccessible"):
                continue
            port = int(endpoint.get("Port") or 0)
            engine = db.get("Engine", "")
            arn = db.get("DBInstanceArn", "")
            tags = (
                safe_tags(
                    ctx,
                    self.name,
                    "rds:ListTagsForResource",
                    lambda a=arn: rds.list_tags_for_resource(ResourceName=a).get("TagList", []),
                )
                if arn
                else {}
            )
            cluster = db.get("DBClusterIdentifier")
            findings.append(
                ctx.finding(
                    service="rds",
                    resource_type="aurora-instance" if cluster else "db-instance",
                    resource_id=db["DBInstanceIdentifier"],
                    arn=arn,
                    targets=[target(host, [port] if port else [], [], [])] if host else [],
                    exposure="RDS DB instance is publicly accessible",
                    tags=tags,
                    details={
                        "engine": engine,
                        "engine_version": db.get("EngineVersion"),
                        "port": port,
                        "cluster": cluster,
                        "publicly_accessible": True,
                        "status": db.get("DBInstanceStatus"),
                        "vpc_security_groups": [g.get("VpcSecurityGroupId") for g in db.get("VpcSecurityGroups", [])],
                    },
                )
            )
        # Aurora cluster endpoints resolve to a member; inventory them for DNS mapping.
        try:
            for cl in paginate(rds, "describe_db_clusters", "DBClusters"):
                for key in ("Endpoint", "ReaderEndpoint"):
                    if cl.get(key):
                        ctx.inventory.dns_names[norm_dns(cl[key])] = (
                            f"rds-cluster:{cl['DBClusterIdentifier']} ({ctx.account_id})"
                        )
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "rds:DescribeDBClusters", exc)
        return findings
