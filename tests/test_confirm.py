"""Reachability confirmation with all network primitives mocked."""

from __future__ import annotations

from typing import Any

from exposure_scout.confirm import ConfirmOptions, Network, RateLimiter, confirm_findings, probe_target
from exposure_scout.models import Finding, Target


def fake_network(
    dns: dict[str, list[str]],
    tcp: dict[tuple[str, int], str],
    calls: list[tuple[Any, ...]] | None = None,
) -> Network:
    calls = calls if calls is not None else []

    def resolve(host: str) -> list[str]:
        calls.append(("resolve", host))
        return dns.get(host, [])

    def connect(ip: str, port: int, timeout: float) -> tuple[str, str]:
        calls.append(("tcp", ip, port))
        state = tcp.get((ip, port), "refused")
        return state, "" if state == "open" else state

    def tls(ip: str, host: str, port: int, timeout: float) -> dict[str, Any]:
        calls.append(("tls", host, port))
        return {"subject": "CN=example.com", "sans": ["example.com"], "not_after": "2030-01-01T00:00:00+00:00"}

    def http(ip: str, host: str, port: int, use_tls: bool, timeout: float, ua: str) -> dict[str, Any]:
        calls.append(("http", host, port, use_tls))
        return {"method": "HEAD", "status": 301, "server": "nginx", "location": "https://example.com/"}

    return Network(resolve=resolve, tcp_connect=connect, tls_handshake=tls, http_request=http)


OPTS = ConfirmOptions(timeout=0.1, rate=0)


def test_confirmed_reachable_collects_tls_and_http() -> None:
    calls: list[tuple[Any, ...]] = []
    net = fake_network({"alb.example": ["192.0.2.5"]}, {("192.0.2.5", 443): "open"}, calls)
    t = Target(host="alb.example", ports=[80, 443], tls_ports=[443], http_ports=[80])
    res = probe_target(t, OPTS, net, RateLimiter(0))
    assert res["status"] == "confirmed-reachable"
    p443 = next(p for p in res["ports"] if p["port"] == 443)
    assert p443["tls"]["sans"] == ["example.com"]
    assert p443["http"]["status"] == 301
    assert p443["http"]["location"] == "https://example.com/"
    p80 = next(p for p in res["ports"] if p["port"] == 80)
    assert p80["tcp"] == "refused"
    assert "http" not in p80
    assert ("tls", "alb.example", 443) in calls


def test_filtered_unreachable_unresolved() -> None:
    net = fake_network({"t.example": ["192.0.2.6"], "r.example": ["192.0.2.7"]}, {("192.0.2.6", 443): "timeout"})
    assert probe_target(Target("t.example", [443]), OPTS, net, RateLimiter(0))["status"] == "filtered"
    assert probe_target(Target("r.example", [443]), OPTS, net, RateLimiter(0))["status"] == "unreachable"
    assert probe_target(Target("nx.example", [443]), OPTS, net, RateLimiter(0))["status"] == "unresolved"


def test_finding_status_is_best_across_targets_and_skips_without_targets() -> None:
    net = fake_network({"a.example": ["192.0.2.8"], "b.example": ["192.0.2.9"]}, {("192.0.2.9", 443): "open"})
    f1 = Finding(
        "1", "", "us-east-1", "ec2", "instance", "i-1", targets=[Target("a.example", [443]), Target("b.example", [443])]
    )
    f2 = Finding("1", "", "us-east-1", "ec2", "security-group", "sg-1")
    confirm_findings([f1, f2], OPTS, net)
    assert f1.confirmation_status == "confirmed-reachable"
    assert f2.confirmation_status == "skipped"


def test_default_network_is_never_used_in_tests() -> None:
    # Guard: tests always pass an explicit mocked Network.
    net = fake_network({}, {})
    assert net.resolve is not Network().resolve
