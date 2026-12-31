"""Route 53 public hosted zones: collect A, AAAA, CNAME and alias records.

Mapping records to resources and dangling-DNS detection happen after all accounts are
scanned (see :mod:`exposure_scout.dns`), because a record in one account can point at a
resource in another.
"""

from __future__ import annotations

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector
from exposure_scout.models import DnsRecord, Finding

RECORD_TYPES = {"A", "AAAA", "CNAME"}


class Route53Collector(Collector):
    name = "route53"
    scope = "global"
    inventory_categories = ("route53",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        r53 = ctx.client("route53", "us-east-1")
        try:
            zones = paginate(r53, "list_hosted_zones", "HostedZones")
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "route53:ListHostedZones", exc)
            return []
        for zone in zones:
            if (zone.get("Config") or {}).get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            try:
                records = paginate(r53, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zone_id)
            except Exception as exc:  # noqa: BLE001
                ctx.record_error(self.name, f"route53:ListResourceRecordSets:{zone_id}", exc)
                continue
            for rr in records:
                if rr.get("Type") not in RECORD_TYPES:
                    continue
                alias = "AliasTarget" in rr
                if alias:
                    values = [rr["AliasTarget"]["DNSName"]]
                else:
                    values = [v["Value"] for v in rr.get("ResourceRecords", [])]
                ctx.dns_records.append(
                    DnsRecord(
                        account_id=ctx.account_id,
                        account_name=ctx.account_name,
                        zone_id=zone_id,
                        zone_name=zone["Name"].rstrip("."),
                        name=rr["Name"].rstrip("."),
                        type=rr["Type"],
                        values=values,
                        alias=alias,
                    )
                )
        return []
