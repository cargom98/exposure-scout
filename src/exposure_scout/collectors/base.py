"""Collector interface and shared helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import boto3

from exposure_scout.aws import client, error_code, error_message
from exposure_scout.models import DnsRecord, Finding, Inventory, ScanError, Target
from exposure_scout.ownership import normalize_tags

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"


@dataclass
class CollectContext:
    session: boto3.Session
    account_id: str
    account_name: str
    region: str
    errors: list[ScanError] = field(default_factory=list)
    inventory: Inventory = field(default_factory=Inventory)
    dns_records: list[DnsRecord] = field(default_factory=list)
    tag_keys: tuple[str, ...] = ()

    def client(self, service: str, region: str | None = None) -> Any:
        return client(self.session, service, region or self.region)

    def record_error(self, service: str, operation: str, exc: BaseException) -> None:
        self.errors.append(
            ScanError(
                account_id=self.account_id,
                region=self.region,
                service=service,
                operation=operation,
                code=error_code(exc),
                message=error_message(exc),
            )
        )

    def finding(self, **kwargs: Any) -> Finding:
        kwargs.setdefault("account_id", self.account_id)
        kwargs.setdefault("account_name", self.account_name)
        kwargs.setdefault("region", self.region)
        return Finding(**kwargs)


class Collector(ABC):
    """One service collector. ``scope`` is ``regional`` or ``global``."""

    name: str = ""
    scope: str = "regional"
    # Inventory categories this collector fills (used to mark incomplete evidence).
    inventory_categories: tuple[str, ...] = ()

    @abstractmethod
    def collect(self, ctx: CollectContext) -> list[Finding]:
        """Return findings. The scanner catches exceptions and records them."""


def target(
    host: str,
    ports: list[int] | None = None,
    tls_ports: list[int] | None = None,
    http_ports: list[int] | None = None,
) -> Target:
    return Target(
        host=host if _is_ip(host) else host.rstrip(".").lower(),
        ports=sorted(set(ports or [])),
        tls_ports=sorted(set(tls_ports or [])),
        http_ports=sorted(set(http_ports or [])),
    )


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def safe_tags(ctx: CollectContext, service: str, operation: str, fn: Any) -> dict[str, str]:
    """Fetch tags; a tag failure is recorded but does not drop the finding."""
    try:
        return normalize_tags(fn())
    except Exception as exc:  # noqa: BLE001 - recorded, scan continues
        ctx.record_error(service, operation, exc)
        return {}
