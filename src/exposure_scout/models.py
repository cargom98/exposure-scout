"""Data models shared by collectors, confirmation, severity and outputs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Target:
    """A host (DNS name or IP) and the ports worth probing on it."""

    host: str
    ports: list[int] = field(default_factory=list)
    tls_ports: list[int] = field(default_factory=list)
    http_ports: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """One potentially internet-exposed resource (or DNS record)."""

    account_id: str
    account_name: str
    region: str
    service: str
    resource_type: str
    resource_id: str
    arn: str = ""
    targets: list[Target] = field(default_factory=list)
    exposure: str = ""
    tags: dict[str, str] = field(default_factory=dict)
    owner: dict[str, str] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    dns_records: list[str] = field(default_factory=list)
    base_severity: str = "medium"
    severity: str = "medium"
    severity_reason: str = ""
    confirmation_status: str = "not-checked"
    confirmation: list[dict[str, Any]] = field(default_factory=list)
    finding_id: str = ""

    def __post_init__(self) -> None:
        if not self.finding_id:
            self.finding_id = f"{self.account_id}:{self.region}:{self.service}:{self.resource_type}:{self.resource_id}"

    @property
    def hosts(self) -> list[str]:
        return [t.host for t in self.targets]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanError:
    """A per-account, per-region or per-service failure that did not stop the scan."""

    account_id: str
    region: str
    service: str
    operation: str
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DnsRecord:
    """A record from a public Route 53 hosted zone."""

    account_id: str
    account_name: str
    zone_id: str
    zone_name: str
    name: str
    type: str
    values: list[str]
    alias: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Inventory:
    """Names and addresses that exist in the scanned accounts.

    Used to map DNS records to resources and to decide whether a DNS target
    still exists. ``incomplete`` holds inventory categories whose collection
    failed somewhere (for example ``elb``), so dangling checks never call a
    target missing when the evidence is incomplete.
    """

    dns_names: dict[str, str] = field(default_factory=dict)
    ips: dict[str, str] = field(default_factory=dict)
    buckets: set[str] = field(default_factory=set)
    beanstalk: set[str] = field(default_factory=set)
    incomplete: set[str] = field(default_factory=set)

    def merge(self, other: Inventory) -> None:
        self.dns_names.update(other.dns_names)
        self.ips.update(other.ips)
        self.buckets.update(other.buckets)
        self.beanstalk.update(other.beanstalk)
        self.incomplete.update(other.incomplete)


@dataclass
class ScanResult:
    tool_version: str
    started_at: str
    finished_at: str = ""
    accounts: list[dict[str, str]] = field(default_factory=list)
    regions: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    dns_records: list[DnsRecord] = field(default_factory=list)
    confirmed: bool = False
    mocked: bool = False
    notes: list[str] = field(default_factory=list)
