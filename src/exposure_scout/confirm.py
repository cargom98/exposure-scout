"""Opt-in, non-intrusive reachability confirmation.

For each target host and port: DNS resolution, TCP connect, TLS handshake where TLS is
expected (certificate subject, SANs, expiry), and an HTTP HEAD / falling back to GET / where
HTTP is meaningful. No payloads, no authentication attempts, no crawling, no redirect following.

Only run this against targets you are authorized to test.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from exposure_scout.models import Finding, Target

WARNING = (
    "WARNING: --confirm sends DNS queries, TCP connections, TLS handshakes and HTTP HEAD/GET "
    "requests to the discovered endpoints. Only use it against accounts and endpoints you own "
    "or are explicitly authorized to test."
)

MAX_PORTS_PER_TARGET = 10


class RateLimiter:
    """Thread-safe rate limiter: at most ``rate`` probe steps per second."""

    def __init__(self, rate: float) -> None:
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._next - now)
            self._next = max(now, self._next) + self.interval
        if delay:
            time.sleep(delay)


@dataclass
class ConfirmOptions:
    timeout: float = 5.0
    rate: float = 10.0
    workers: int = 10
    user_agent: str = "exposure-scout/0.1 (reachability check)"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class Network:
    """Network primitives, injectable so tests never touch the network."""

    resolve: Callable[[str], list[str]] = field(default=lambda h: default_resolve(h))
    tcp_connect: Callable[[str, int, float], tuple[str, str]] = field(
        default=lambda ip, p, t: default_tcp_connect(ip, p, t)
    )
    tls_handshake: Callable[[str, str, int, float], dict[str, Any]] = field(
        default=lambda ip, host, p, t: default_tls(ip, host, p, t)
    )
    http_request: Callable[[str, str, int, bool, float, str], dict[str, Any]] = field(
        default=lambda ip, host, p, tls, t, ua: default_http(ip, host, p, tls, t, ua)
    )


def default_resolve(host: str) -> list[str]:
    if _is_ip(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in out:
            out.append(addr)
    return out


def default_tcp_connect(ip: str, port: int, timeout: float) -> tuple[str, str]:
    """Return (state, detail): open, refused, timeout or error."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return "open", ""
    except ConnectionRefusedError:
        return "refused", "connection refused"
    except TimeoutError:
        return "timeout", "timed out"
    except OSError as exc:
        return "error", str(exc)
    finally:
        sock.close()


def parse_certificate(der: bytes) -> dict[str, Any]:
    """Parse subject, SANs and expiry from a DER certificate."""
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover
        return {"note": "install exposure-scout[tls] to decode certificates"}
    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        sans = []
    not_after = cert.not_valid_after_utc
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": list(sans),
        "not_after": not_after.isoformat(),
        "expired": not_after < datetime.now(timezone.utc),
    }


def default_tls(ip: str, host: str, port: int, timeout: float) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    # Record the certificate even if it would fail validation; validation is not the goal.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        with ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            info: dict[str, Any] = {
                "tls_version": tls_sock.version(),
                "cipher": (tls_sock.cipher() or ("",))[0],
            }
        if der:
            info.update(parse_certificate(der))
        return info
    except (ssl.SSLError, OSError) as exc:
        return {"error": str(exc)}
    finally:
        raw.close()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(  # type: ignore[attr-defined]
            sock, server_hostname=None if _is_ip(self.host) else self.host
        )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def default_http(ip: str, host: str, port: int, tls: bool, timeout: float, user_agent: str) -> dict[str, Any]:
    """HEAD / and, if HEAD is not allowed, GET /. Reads at most 1 KiB. Redirects not followed."""
    last: dict[str, Any] = {"method": "GET", "error": "no response"}
    for method in ("HEAD", "GET"):
        conn: http.client.HTTPConnection
        if tls:
            conn = _PinnedHTTPSConnection(host, ip, port, timeout)
        else:
            conn = _PinnedHTTPConnection(host, ip, port, timeout)
        try:
            conn.request(method, "/", headers={"User-Agent": user_agent, "Host": host})
            resp = conn.getresponse()
            resp.read(1024)
            last = {
                "method": method,
                "status": resp.status,
                "server": resp.getheader("Server"),
                "location": resp.getheader("Location"),
            }
            if method == "HEAD" and resp.status in (405, 501):
                continue
            return last
        except (OSError, http.client.HTTPException) as exc:
            return {"method": method, "error": str(exc)}
        finally:
            conn.close()
    return last


def _ports_for(t: Target) -> list[int]:
    ports = list(t.ports) or [443]
    return ports[:MAX_PORTS_PER_TARGET]


def probe_target(t: Target, opts: ConfirmOptions, net: Network, limiter: RateLimiter) -> dict[str, Any]:
    result: dict[str, Any] = {"host": t.host, "addresses": [], "ports": []}
    limiter.wait()
    addresses = net.resolve(t.host)
    result["addresses"] = addresses
    if not addresses:
        result["status"] = "unresolved"
        return result
    ip = addresses[0]
    states: list[str] = []
    for port in _ports_for(t):
        limiter.wait()
        state, detail = net.tcp_connect(ip, port, opts.timeout)
        entry: dict[str, Any] = {"port": port, "address": ip, "tcp": state}
        if detail:
            entry["detail"] = detail
        if state == "open":
            use_tls = port in t.tls_ports
            if use_tls:
                limiter.wait()
                entry["tls"] = net.tls_handshake(ip, t.host, port, opts.timeout)
            if use_tls or port in t.http_ports:
                limiter.wait()
                entry["http"] = net.http_request(ip, t.host, port, use_tls, opts.timeout, opts.user_agent)
        states.append(state)
        result["ports"].append(entry)
    if "open" in states:
        result["status"] = "confirmed-reachable"
    elif "timeout" in states:
        result["status"] = "filtered"
    else:
        # refused or error on every probed port
        result["status"] = "unreachable"
    return result


RANK = {"confirmed-reachable": 3, "filtered": 2, "unreachable": 1, "unresolved": 0}


def confirm_finding(f: Finding, opts: ConfirmOptions, net: Network, limiter: RateLimiter) -> None:
    if not f.targets:
        f.confirmation_status = "skipped"
        f.confirmation = [{"note": "no host or IP to probe (configuration-only finding)"}]
        return
    results = [probe_target(t, opts, net, limiter) for t in f.targets]
    f.confirmation = results
    f.confirmation_status = max((r["status"] for r in results), key=lambda s: RANK.get(s, 0))


def confirm_findings(
    findings: list[Finding],
    opts: ConfirmOptions | None = None,
    net: Network | None = None,
) -> None:
    opts = opts or ConfirmOptions()
    net = net or Network()
    limiter = RateLimiter(opts.rate)
    with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
        list(pool.map(lambda f: confirm_finding(f, opts, net, limiter), findings))
