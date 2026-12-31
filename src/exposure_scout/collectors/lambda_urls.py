"""Lambda function URLs, flagging AuthType NONE.

Uses ListFunctionUrlConfigs (covers URLs on the unqualified function and on aliases). If that
call is unavailable, falls back to GetFunctionUrlConfig on the unqualified function, which only
sees the unqualified URL.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, safe_tags, target
from exposure_scout.models import Finding


class LambdaUrlCollector(Collector):
    name = "lambda"
    scope = "regional"
    inventory_categories = ("lambda",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        lam = ctx.client("lambda")
        findings: list[Finding] = []
        try:
            functions = paginate(lam, "list_functions", "Functions")
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "lambda:ListFunctions", exc)
            ctx.inventory.incomplete.add("lambda")
            return findings
        for fn in functions:
            name = fn["FunctionName"]
            for cfg in self._urls(ctx, lam, name):
                url = cfg.get("FunctionUrl", "")
                host = urlparse(url).hostname or ""
                if host:
                    ctx.inventory.dns_names[host.lower()] = f"lambda:{name} ({ctx.account_id})"
                auth = cfg.get("AuthType", "")
                arn = cfg.get("FunctionArn", fn["FunctionArn"])
                parts = arn.split(":")
                resource_id = f"{name}:{parts[7]}" if len(parts) > 7 else name
                tags = safe_tags(
                    ctx,
                    self.name,
                    "lambda:ListTags",
                    lambda a=fn["FunctionArn"]: lam.list_tags(Resource=a).get("Tags", {}),
                )
                findings.append(
                    ctx.finding(
                        service="lambda",
                        resource_type="function-url",
                        resource_id=resource_id,
                        arn=arn,
                        targets=[target(host, [443], [443], [])] if host else [],
                        exposure=(
                            "Lambda function URL with AuthType NONE (no authentication)"
                            if auth == "NONE"
                            else f"Lambda function URL with AuthType {auth}"
                        ),
                        tags=tags,
                        details={
                            "function_url": url,
                            "auth_type": auth,
                            "invoke_mode": cfg.get("InvokeMode"),
                            "cors": cfg.get("Cors"),
                        },
                    )
                )
        return findings

    def _urls(self, ctx: CollectContext, lam: Any, name: str) -> list[dict[str, Any]]:
        try:
            return paginate(lam, "list_function_url_configs", "FunctionUrlConfigs", FunctionName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "AccessDeniedException":
                ctx.record_error(self.name, "lambda:ListFunctionUrlConfigs", exc)
                ctx.inventory.incomplete.add("lambda")
                return []
        except Exception:  # noqa: BLE001 - fall back below
            pass
        try:
            return [lam.get_function_url_config(FunctionName=name)]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                return []
            ctx.record_error(self.name, "lambda:GetFunctionUrlConfig", exc)
            ctx.inventory.incomplete.add("lambda")
            return []
