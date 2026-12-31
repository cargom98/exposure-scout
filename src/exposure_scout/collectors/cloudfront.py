"""CloudFront distributions and their origins (global service)."""

from __future__ import annotations

from typing import Any

from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.collectors.elb import norm_dns
from exposure_scout.models import Finding


class CloudFrontCollector(Collector):
    name = "cloudfront"
    scope = "global"
    inventory_categories = ("cloudfront",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        cf = ctx.client("cloudfront", "us-east-1")
        findings: list[Finding] = []
        try:
            items: list[dict[str, Any]] = []
            marker: str | None = None
            while True:
                kwargs = {"Marker": marker} if marker else {}
                page = cf.list_distributions(**kwargs).get("DistributionList", {})
                items.extend(page.get("Items", []) or [])
                if page.get("IsTruncated") and page.get("NextMarker"):
                    marker = page["NextMarker"]
                else:
                    break
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "cloudfront:ListDistributions", exc)
            ctx.inventory.incomplete.add("cloudfront")
            return findings
        for dist in items:
            label = f"cloudfront:{dist['Id']} ({ctx.account_id})"
            ctx.inventory.dns_names[norm_dns(dist["DomainName"])] = label
            aliases = list((dist.get("Aliases") or {}).get("Items", []) or [])
            origins = [
                {
                    "id": o.get("Id"),
                    "domain_name": o.get("DomainName"),
                    "origin_path": o.get("OriginPath", ""),
                    "type": "s3" if "S3OriginConfig" in o else "custom",
                }
                for o in (dist.get("Origins") or {}).get("Items", []) or []
            ]
            arn = dist.get("ARN", "")
            tags = (
                safe_tags(
                    ctx,
                    self.name,
                    "cloudfront:ListTagsForResource",
                    lambda a=arn: cf.list_tags_for_resource(Resource=a)["Tags"].get("Items", []),
                )
                if arn
                else {}
            )
            enabled = bool(dist.get("Enabled"))
            findings.append(
                ctx.finding(
                    region="global",
                    service="cloudfront",
                    resource_type="distribution",
                    resource_id=dist["Id"],
                    arn=arn,
                    targets=[target(dist["DomainName"], [80, 443], [443], [80])],
                    exposure="CloudFront distribution" + ("" if enabled else " (disabled)"),
                    tags=tags,
                    details={
                        "domain_name": dist["DomainName"],
                        "aliases": aliases,
                        "origins": origins,
                        "enabled": enabled,
                        "status": dist.get("Status"),
                        "web_acl_id": dist.get("WebACLId", ""),
                    },
                )
            )
        return findings
