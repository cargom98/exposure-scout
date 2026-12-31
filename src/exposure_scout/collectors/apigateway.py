"""API Gateway REST APIs (v1) and HTTP/WebSocket APIs (v2), excluding private APIs."""

from __future__ import annotations

from typing import Any

from exposure_scout.aws import paginate
from exposure_scout.collectors.base import CollectContext, Collector, target
from exposure_scout.collectors.elb import norm_dns
from exposure_scout.models import Finding


class ApiGatewayCollector(Collector):
    name = "apigateway"
    scope = "regional"
    inventory_categories = ("apigateway",)

    def collect(self, ctx: CollectContext) -> list[Finding]:
        findings: list[Finding] = []
        failed = False
        try:
            findings.extend(self._rest(ctx))
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "apigateway:GetRestApis", exc)
            failed = True
        try:
            findings.extend(self._v2(ctx))
        except Exception as exc:  # noqa: BLE001
            ctx.record_error(self.name, "apigatewayv2:GetApis", exc)
            failed = True
        if failed:
            ctx.inventory.incomplete.add("apigateway")
        return findings

    def _rest(self, ctx: CollectContext) -> list[Finding]:
        apigw = ctx.client("apigateway")
        findings: list[Finding] = []
        for api in paginate(apigw, "get_rest_apis", "items"):
            endpoint_cfg = api.get("endpointConfiguration", {}) or {}
            types = [t.upper() for t in endpoint_cfg.get("types", [])]
            host = f"{api['id']}.execute-api.{ctx.region}.amazonaws.com"
            ctx.inventory.dns_names[host] = f"apigateway:{api.get('name')} ({ctx.account_id})"
            if types == ["PRIVATE"] or (types and "PRIVATE" in types and len(types) == 1):
                continue
            if api.get("disableExecuteApiEndpoint"):
                # Default endpoint disabled; reachable only via custom domains (not enumerated).
                exposure = "REST API with default execute-api endpoint disabled"
            else:
                exposure = "public REST API endpoint"
            findings.append(
                ctx.finding(
                    service="apigateway",
                    resource_type="rest-api",
                    resource_id=api["id"],
                    arn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api['id']}",
                    targets=[target(host, [443], [443], [])],
                    exposure=exposure,
                    tags=dict(api.get("tags", {}) or {}),
                    details={
                        "name": api.get("name"),
                        "endpoint_types": types,
                        "disable_execute_api_endpoint": bool(api.get("disableExecuteApiEndpoint")),
                        "api_key_source": api.get("apiKeySource"),
                    },
                )
            )
        return findings

    def _v2(self, ctx: CollectContext) -> list[Finding]:
        apigw = ctx.client("apigatewayv2")
        findings: list[Finding] = []
        apis: list[dict[str, Any]] = paginate(apigw, "get_apis", "Items")
        for api in apis:
            endpoint = api.get("ApiEndpoint", "")
            host = endpoint.replace("https://", "").replace("http://", "").split("/")[0]
            if not host:
                host = f"{api['ApiId']}.execute-api.{ctx.region}.amazonaws.com"
            ctx.inventory.dns_names[norm_dns(host)] = f"apigateway:{api.get('Name')} ({ctx.account_id})"
            disabled = bool(api.get("DisableExecuteApiEndpoint"))
            proto = api.get("ProtocolType", "HTTP")
            findings.append(
                ctx.finding(
                    service="apigateway",
                    resource_type=f"{proto.lower()}-api",
                    resource_id=api["ApiId"],
                    arn=f"arn:aws:apigateway:{ctx.region}::/apis/{api['ApiId']}",
                    targets=[target(host, [443], [443], [])],
                    exposure=(
                        f"{proto} API with default execute-api endpoint disabled"
                        if disabled
                        else f"public {proto} API endpoint"
                    ),
                    tags=dict(api.get("Tags", {}) or {}),
                    details={
                        "name": api.get("Name"),
                        "protocol": proto,
                        "disable_execute_api_endpoint": disabled,
                    },
                )
            )
        return findings
