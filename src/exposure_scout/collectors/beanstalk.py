"""Elastic Beanstalk environment CNAMEs (inventory only, for dangling-DNS checks)."""

from __future__ import annotations

from exposure_scout.collectors.base import CollectContext, Collector
from exposure_scout.collectors.elb import norm_dns
from exposure_scout.models import Finding


class BeanstalkCollector(Collector):
    name = "elasticbeanstalk"
    scope = "regional"
    inventory_categories = ("beanstalk",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        eb = ctx.client("elasticbeanstalk")
        try:
            envs = eb.describe_environments(IncludeDeleted=False)["Environments"]
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "elasticbeanstalk:DescribeEnvironments", exc)
            ctx.inventory.incomplete.add("beanstalk")
            return []
        for env in envs:
            label = f"elasticbeanstalk:{env.get('EnvironmentName')} ({ctx.account_id})"
            for key in ("CNAME", "EndpointURL"):
                if env.get(key):
                    value = norm_dns(env[key])
                    ctx.inventory.beanstalk.add(value)
                    ctx.inventory.dns_names[value] = label
        return []
