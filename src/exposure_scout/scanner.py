"""Scan orchestration across accounts and regions."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

import boto3

from exposure_scout import __version__
from exposure_scout.aws import (
    Account,
    AccountAccessError,
    assume_role,
    caller_identity,
    enabled_regions,
    error_code,
    error_message,
)
from exposure_scout.collectors import ALL_COLLECTORS
from exposure_scout.collectors.base import CollectContext, Collector
from exposure_scout.confirm import ConfirmOptions, Network, confirm_findings
from exposure_scout.dns import analyze_dns
from exposure_scout.models import Finding, Inventory, ScanError, ScanResult
from exposure_scout.ownership import DEFAULT_TAG_KEYS, ownership
from exposure_scout.severity import assign
from exposure_scout.sso import SSOAccountError


@dataclass
class ScanConfig:
    accounts: list[Account]
    regions: list[str] | None = None  # None = all enabled regions per account
    role_name: str = "ExposureAuditRole"
    external_id: str | None = None
    assume: bool = True
    services: list[str] | None = None
    tag_keys: tuple[str, ...] = DEFAULT_TAG_KEYS
    workers: int = 8
    confirm: bool = False
    confirm_options: ConfirmOptions = field(default_factory=ConfirmOptions)
    network: Network | None = None
    mocked: bool = False
    # Optional per-account session factory (used by --sso). Overrides assume/no-assume.
    session_factory: Callable[[Account], boto3.Session] | None = None
    # Optional hook to fill missing account names; defaults to Organizations.
    name_lookup: bool = True


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _collectors(services: list[str] | None) -> list[Collector]:
    cols = [c() for c in ALL_COLLECTORS]
    if services:
        wanted = set(services)
        cols = [c for c in cols if c.name in wanted]
    return cols


def _scan_account(
    base: boto3.Session, account: Account, cfg: ScanConfig, collectors: list[Collector]
) -> tuple[list[Finding], list[ScanError], Inventory, list, list[str], str]:
    findings: list[Finding] = []
    errors: list[ScanError] = []
    inventory = Inventory()
    dns_records: list = []
    name = account.name
    try:
        if cfg.session_factory is not None:
            session = cfg.session_factory(account)
        elif cfg.assume:
            session = assume_role(base, account.account_id, cfg.role_name, cfg.external_id)
        else:
            session = base
    except AccountAccessError as exc:
        errors.append(ScanError(account.account_id, "global", "sts", "AssumeRole", exc.code, exc.message))
        inventory.incomplete.update(cat for c in collectors for cat in c.inventory_categories)
        return findings, errors, inventory, dns_records, [], name
    except SSOAccountError as exc:
        errors.append(ScanError(account.account_id, "global", "sso", "GetRoleCredentials", exc.code, exc.message))
        inventory.incomplete.update(cat for c in collectors for cat in c.inventory_categories)
        return findings, errors, inventory, dns_records, [], name

    if cfg.regions:
        regions = list(cfg.regions)
    else:
        try:
            regions = enabled_regions(session)
        except Exception as exc:  # noqa: BLE001
            errors.append(
                ScanError(
                    account.account_id,
                    "global",
                    "ec2",
                    "DescribeRegions",
                    error_code(exc),
                    error_message(exc),
                )
            )
            regions = [session.region_name or "us-east-1"]

    jobs: list[tuple[Collector, str]] = []
    for c in collectors:
        if c.scope == "global":
            jobs.append((c, "global"))
        else:
            jobs.extend((c, r) for r in regions)

    def run(job: tuple[Collector, str]) -> CollectContext:
        collector, region = job
        ctx = CollectContext(
            session=session,
            account_id=account.account_id,
            account_name=name,
            region=region if region != "global" else (session.region_name or "us-east-1"),
        )
        try:
            found = collector.collect(ctx)
        except Exception as exc:  # noqa: BLE001 - never crash the scan
            ctx.record_error(collector.name, "collect", exc)
            ctx.inventory.incomplete.update(collector.inventory_categories)
            found = []
        ctx.findings = found  # type: ignore[attr-defined]
        if region == "global":
            for e in ctx.errors:
                e.region = "global"
        return ctx

    with ThreadPoolExecutor(max_workers=max(1, cfg.workers)) as pool:
        for ctx in pool.map(run, jobs):
            findings.extend(getattr(ctx, "findings", []))
            errors.extend(ctx.errors)
            inventory.merge(ctx.inventory)
            dns_records.extend(ctx.dns_records)
    return findings, errors, inventory, dns_records, regions, name


def scan(base: boto3.Session, cfg: ScanConfig) -> ScanResult:
    result = ScanResult(tool_version=__version__, started_at=_now(), mocked=cfg.mocked)
    collectors = _collectors(cfg.services)
    inventory = Inventory()
    dns_records: list = []

    # Fill missing account names from Organizations when possible (best effort).
    accounts = list(cfg.accounts)
    if cfg.name_lookup and any(not a.name for a in accounts):
        try:
            from exposure_scout.aws import list_organization_accounts

            names = {a.account_id: a.name for a in list_organization_accounts(base)}
            for a in accounts:
                a.name = a.name or names.get(a.account_id, "")
        except Exception:  # noqa: BLE001 - names are optional
            pass
    if not cfg.assume:
        try:
            ident = caller_identity(base)
            for a in accounts:
                if a.account_id != ident["account_id"]:
                    result.notes.append(
                        f"--no-assume-role: account {a.account_id} is not the caller account "
                        f"{ident['account_id']}; results reflect the caller account"
                    )
        except Exception:  # noqa: BLE001
            pass

    def run_account(a: Account):  # type: ignore[no-untyped-def]
        return a, _scan_account(base, a, cfg, collectors)

    account_workers = max(1, min(len(accounts) or 1, cfg.workers))
    with ThreadPoolExecutor(max_workers=account_workers) as pool:
        for account, (findings, errors, inv, recs, regions, name) in pool.map(run_account, accounts):
            result.accounts.append({"account_id": account.account_id, "account_name": name})
            result.regions[account.account_id] = regions
            result.findings.extend(findings)
            result.errors.extend(errors)
            inventory.merge(inv)
            dns_records.extend(recs)

    result.dns_records = dns_records
    if any(c.name == "route53" for c in collectors):
        result.findings.extend(analyze_dns(dns_records, inventory, result.findings))

    for f in result.findings:
        f.owner = ownership(f.tags, f.account_id, f.account_name, cfg.tag_keys)

    if cfg.confirm:
        confirm_findings(result.findings, cfg.confirm_options, cfg.network)
        result.confirmed = True

    for f in result.findings:
        assign(f)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.findings.sort(key=lambda f: (order.get(f.severity, 9), f.account_id, f.service, f.region, f.resource_id))
    result.finished_at = _now()
    return result
