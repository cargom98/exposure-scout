"""EKS clusters with a public Kubernetes API endpoint."""

from __future__ import annotations

from urllib.parse import urlparse

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, target
from exposure_scout.models import Finding


class EksCollector(Collector):
    name = "eks"
    scope = "regional"
    inventory_categories = ("eks",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        eks = ctx.client("eks")
        try:
            names = paginate(eks, "list_clusters", "clusters")
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "eks:ListClusters", exc)
            ctx.inventory.incomplete.add("eks")
            return []
        findings: list[Finding] = []
        for name in names:
            try:
                cl = eks.describe_cluster(name=name)["cluster"]
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"eks:DescribeCluster:{name}", exc)
                continue
            host = urlparse(cl.get("endpoint", "")).hostname or ""
            if host:
                ctx.inventory.dns_names[host.lower()] = f"eks:{name} ({ctx.account_id})"
            vpc = cl.get("resourcesVpcConfig", {}) or {}
            if not vpc.get("endpointPublicAccess", True):  # AWS default is public
                continue
            cidrs = list(vpc.get("publicAccessCidrs", []) or [])
            open_world = not cidrs or "0.0.0.0/0" in cidrs or "::/0" in cidrs
            findings.append(
                ctx.finding(
                    service="eks",
                    resource_type="cluster",
                    resource_id=name,
                    arn=cl.get("arn", ""),
                    targets=[target(host, [443], [443], [])] if host else [],
                    exposure=(
                        "EKS public API endpoint open to 0.0.0.0/0"
                        if open_world
                        else "EKS public API endpoint restricted by CIDR"
                    ),
                    tags=dict(cl.get("tags", {}) or {}),
                    details={
                        "endpoint": cl.get("endpoint"),
                        "endpoint_public_access": True,
                        "endpoint_private_access": vpc.get("endpointPrivateAccess"),
                        "public_access_cidrs": cidrs,
                        "open_to_world": open_world,
                        "version": cl.get("version"),
                        "status": cl.get("status"),
                    },
                )
            )
        return findings
