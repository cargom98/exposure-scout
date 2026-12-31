"""Report rendering: JSON, CSV, Markdown and SARIF, plus summaries."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter, defaultdict
from typing import Any

from exposure_scout.models import SEVERITIES, ScanResult

FORMATS = ("json", "csv", "markdown", "sarif")
EXTENSIONS = {"json": "json", "csv": "csv", "markdown": "md", "sarif": "sarif"}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def summarize(result: ScanResult) -> dict[str, Any]:
    by_sev = Counter(f.severity for f in result.findings)
    by_service = Counter(f.service for f in result.findings)
    by_account: dict[str, Counter[str]] = defaultdict(Counter)
    by_confirmation = Counter(f.confirmation_status for f in result.findings)
    names = {a["account_id"]: a.get("account_name", "") for a in result.accounts}
    for a in result.accounts:
        by_account[a["account_id"]]  # include accounts with zero findings
    for f in result.findings:
        by_account[f.account_id][f.severity] += 1
        by_account[f.account_id]["total"] += 1
    return {
        "total_findings": len(result.findings),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_service": dict(sorted(by_service.items())),
        "by_account": {
            acct: {
                "account_name": names.get(acct, ""),
                "total": c.get("total", 0),
                **{s: c.get(s, 0) for s in SEVERITIES},
            }
            for acct, c in sorted(by_account.items())
        },
        "by_confirmation": dict(sorted(by_confirmation.items())),
        "errors": len(result.errors),
        "dns_records_examined": len(result.dns_records),
    }


def _meta(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": "exposure-scout",
        "tool_version": result.tool_version,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "confirmation_enabled": result.confirmed,
        "mocked_example_data": result.mocked,
        "accounts": result.accounts,
        "regions": result.regions,
        "notes": result.notes,
    }


def to_json(result: ScanResult) -> str:
    doc = {
        "metadata": _meta(result),
        "summary": summarize(result),
        "findings": [f.to_dict() for f in result.findings],
        "errors": [e.to_dict() for e in result.errors],
        "dns_records": [r.to_dict() for r in result.dns_records],
    }
    return json.dumps(doc, indent=2, default=str) + "\n"


CSV_COLUMNS = [
    "finding_id",
    "severity",
    "base_severity",
    "confirmation_status",
    "account_id",
    "account_name",
    "region",
    "service",
    "resource_type",
    "resource_id",
    "arn",
    "hosts",
    "ports",
    "exposure",
    "owner",
    "dns_records",
    "severity_reason",
]


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for f in result.findings:
        ports = sorted({p for t in f.targets for p in t.ports})
        owner = ";".join(f"{k}={v}" for k, v in f.owner.items() if k not in ("account_id",))
        writer.writerow(
            {
                "finding_id": f.finding_id,
                "severity": f.severity,
                "base_severity": f.base_severity,
                "confirmation_status": f.confirmation_status,
                "account_id": f.account_id,
                "account_name": f.account_name,
                "region": f.region,
                "service": f.service,
                "resource_type": f.resource_type,
                "resource_id": f.resource_id,
                "arn": f.arn,
                "hosts": " ".join(f.hosts),
                "ports": " ".join(str(p) for p in ports),
                "exposure": f.exposure,
                "owner": owner,
                "dns_records": "; ".join(f.dns_records),
                "severity_reason": f.severity_reason,
            }
        )
    return buf.getvalue()


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _owner_label(f: Any) -> str:
    parts = [f"{k}={v}" for k, v in f.owner.items() if k not in ("account_id", "account_name")]
    return ", ".join(parts) if parts else "(no ownership tags)"


def to_markdown(result: ScanResult) -> str:
    s = summarize(result)
    lines: list[str] = ["# exposure-scout report", ""]
    if result.mocked:
        lines += [
            "> **MOCKED EXAMPLE DATA.** Generated against a moto-simulated AWS Organization. "
            "Account IDs, resources and confirmation results are fictitious.",
            "",
        ]
    lines += [
        f"- Tool version: {result.tool_version}",
        f"- Started: {result.started_at} (UTC)",
        f"- Accounts scanned: {len(result.accounts)}",
        f"- Reachability confirmation: {'enabled' if result.confirmed else 'disabled'}",
        f"- Findings: {s['total_findings']}",
        f"- Errors: {s['errors']}",
        "",
        "## Summary by severity",
        "",
        "| Severity | Findings |",
        "|---|---:|",
    ]
    lines += [f"| {k} | {v} |" for k, v in s["by_severity"].items()]
    lines += [
        "",
        "## Summary by account",
        "",
        "| Account | Name | Total | critical | high | medium | low | info |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for acct, row in s["by_account"].items():
        lines.append(
            f"| {acct} | {_md(row['account_name'])} | {row['total']} | {row['critical']} | "
            f"{row['high']} | {row['medium']} | {row['low']} | {row['info']} |"
        )
    lines += ["", "## Summary by service", "", "| Service | Findings |", "|---|---:|"]
    lines += [f"| {k} | {v} |" for k, v in s["by_service"].items()]
    if result.confirmed:
        lines += ["", "## Confirmation results", "", "| Status | Findings |", "|---|---:|"]
        lines += [f"| {k} | {v} |" for k, v in s["by_confirmation"].items()]
    lines += [
        "",
        "## Findings",
        "",
        "| Severity | Account | Region | Service | Resource | Endpoint(s) | Exposure | Owner | DNS | Confirmation |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for f in result.findings:
        acct = f"{f.account_id}" + (f" ({_md(f.account_name)})" if f.account_name else "")
        lines.append(
            f"| {f.severity} | {acct} | {f.region} | {f.service} | "
            f"{_md(f.resource_type)}/{_md(f.resource_id)} | {_md(', '.join(f.hosts)) or '-'} | "
            f"{_md(f.exposure)} | {_md(_owner_label(f))} | {_md('; '.join(f.dns_records)) or '-'} | "
            f"{f.confirmation_status} |"
        )
    if result.errors:
        lines += [
            "",
            "## Errors",
            "",
            "| Account | Region | Service | Operation | Code | Message |",
            "|---|---|---|---|---|---|",
        ]
        for e in result.errors:
            lines.append(f"| {e.account_id} | {e.region} | {e.service} | {e.operation} | {e.code} | {_md(e.message)} |")
    if result.notes:
        lines += ["", "## Notes", ""] + [f"- {_md(n)}" for n in result.notes]
    lines.append("")
    return "\n".join(lines)


def to_sarif(result: ScanResult) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.findings:
        rule_id = f"exposure-scout/{f.service}/{f.resource_type}"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": f"{f.service}-{f.resource_type}".replace("-", "_"),
                "shortDescription": {"text": f"{f.service} {f.resource_type} exposure"},
                "helpUri": "https://github.com/cargom98/exposure-scout",
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {
                    "text": f"[{f.severity}] {f.exposure} - {f.resource_id} "
                    f"(account {f.account_id}{' ' + f.account_name if f.account_name else ''}, "
                    f"{f.region}); confirmation: {f.confirmation_status}"
                },
                "locations": [
                    {
                        "logicalLocations": [
                            {
                                "name": f.resource_id,
                                "fullyQualifiedName": f.arn or f.finding_id,
                                "kind": "resource",
                            }
                        ]
                    }
                ],
                "partialFingerprints": {"exposure_scoutFindingId": f.finding_id},
                "properties": {
                    "severity": f.severity,
                    "baseSeverity": f.base_severity,
                    "accountId": f.account_id,
                    "accountName": f.account_name,
                    "region": f.region,
                    "hosts": f.hosts,
                    "owner": f.owner,
                    "dnsRecords": f.dns_records,
                    "confirmationStatus": f.confirmation_status,
                    "tags": {"exposure-scout": [f.severity, f.service]},
                },
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "exposure-scout",
                        "version": result.tool_version,
                        "informationUri": "https://github.com/cargom98/exposure-scout",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": result.started_at,
                        "endTimeUtc": result.finished_at,
                        "toolExecutionNotifications": [
                            {
                                "level": "error",
                                "message": {
                                    "text": f"{e.account_id}/{e.region}/{e.service} "
                                    f"{e.operation}: {e.code}: {e.message}"
                                },
                            }
                            for e in result.errors
                        ],
                    }
                ],
                "results": results,
                "properties": {"summary": summarize(result), "mockedExampleData": result.mocked},
            }
        ],
    }
    return json.dumps(doc, indent=2, default=str) + "\n"


RENDERERS = {"json": to_json, "csv": to_csv, "markdown": to_markdown, "sarif": to_sarif}


def render(result: ScanResult, fmt: str) -> str:
    if fmt not in RENDERERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    return RENDERERS[fmt](result)
