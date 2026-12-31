"""OpenSearch (and legacy Elasticsearch) domains that are not deployed in a VPC."""

from __future__ import annotations

from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.models import Finding


class OpenSearchCollector(Collector):
    name = "opensearch"
    scope = "regional"
    inventory_categories = ("opensearch",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        os_ = ctx.client("opensearch")
        try:
            names = [d["DomainName"] for d in os_.list_domain_names()["DomainNames"]]
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "opensearch:ListDomainNames", exc)
            ctx.inventory.incomplete.add("opensearch")
            return []
        findings: list[Finding] = []
        for i in range(0, len(names), 5):
            chunk = names[i : i + 5]
            try:
                statuses = os_.describe_domains(DomainNames=chunk)["DomainStatusList"]
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, "opensearch:DescribeDomains", exc)
                continue
            for dom in statuses:
                endpoints = dict(dom.get("Endpoints") or {})
                if dom.get("Endpoint"):
                    endpoints.setdefault("default", dom["Endpoint"])
                for ep in endpoints.values():
                    ctx.inventory.dns_names[ep.rstrip(".").lower()] = (
                        f"opensearch:{dom['DomainName']} ({ctx.account_id})"
                    )
                vpc = dom.get("VPCOptions") or {}
                if vpc.get("VPCId"):
                    continue
                if not endpoints:
                    continue
                arn = dom.get("ARN", "")
                tags = (
                    safe_tags(
                        ctx,
                        self.name,
                        "opensearch:ListTags",
                        lambda a=arn: os_.list_tags(ARN=a).get("TagList", []),
                    )
                    if arn
                    else {}
                )
                findings.append(
                    ctx.finding(
                        service="opensearch",
                        resource_type="domain",
                        resource_id=dom["DomainName"],
                        arn=arn,
                        targets=[target(ep, [443], [443], []) for ep in sorted(endpoints.values())],
                        exposure="OpenSearch domain is not in a VPC (public endpoint)",
                        tags=tags,
                        details={
                            "endpoints": endpoints,
                            "engine_version": dom.get("EngineVersion"),
                            "enforce_https": (dom.get("DomainEndpointOptions") or {}).get("EnforceHTTPS"),
                        },
                    )
                )
        return findings
