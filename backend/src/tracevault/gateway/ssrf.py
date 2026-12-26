"""SSRF-hardened outbound URL validation and redirect-checked HTTP fetcher for Record Mode.

Enforces default-deny hostname allowlisting, post-DNS private/loopback/metadata IP
blocking (including IPv4-mapped IPv6), and per-hop redirect re-validation.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolver = Callable[[str, int], Sequence[str]]

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


class SSRFViolationError(ValueError):
    """Raised when an outbound record-mode URL fails SSRF or allowlist controls."""


class HostNotAllowlistedError(SSRFViolationError):
    """Raised when a target hostname is not explicitly permitted by the record allowlist."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if an IP address belongs to loopback, private, metadata, or reserved space."""
    addr: IPAddress = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK


def _host_matches_allowlist(hostname: str, allowlist: Sequence[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for raw_entry in allowlist:
        entry = raw_entry.strip().lower().rstrip(".")
        if not entry:
            continue
        if entry.startswith("*."):
            suffix = entry[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == entry:
            return True
    return False


def validate_outbound_url(
    url: str,
    *,
    allowlist_hosts: Sequence[str],
    allow_private_ips: bool = False,
    resolver: DNSResolver | None = None,
) -> ValidatedTarget:
    """Validate an outbound HTTP(S) URL against allowlist and post-DNS SSRF IP rules."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFViolationError(f"Disallowed URL scheme '{scheme}'; only http/https permitted")
    if parts.username is not None or parts.password is not None:
        raise SSRFViolationError("Embedded URL credentials are forbidden in outbound requests")
    if not parts.hostname:
        raise SSRFViolationError(f"Missing hostname in URL: {url!r}")

    hostname = parts.hostname.lower()
    port = parts.port or (443 if scheme == "https" else 80)

    if not allowlist_hosts or not _host_matches_allowlist(hostname, allowlist_hosts):
        raise HostNotAllowlistedError(
            f"Outbound host '{hostname}' is not in MOCK_GATEWAY_RECORD_ALLOWLIST (default-deny)"
        )

    # Check direct IP literals first before invoking DNS.
    resolved_ips: list[str]
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        resolve_fn = resolver or _default_dns_resolver
        try:
            resolved_ips = list(resolve_fn(hostname, port))
        except OSError as exc:
            raise SSRFViolationError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not resolved_ips:
        raise SSRFViolationError(f"DNS resolution returned no IP addresses for '{hostname}'")

    if not allow_private_ips:
        for ip_str in resolved_ips:
            if is_blocked_ip(ip_str):
                raise SSRFViolationError(
                    f"Blocked SSRF target: '{hostname}' resolved to restricted IP '{ip_str}'"
                )

    return ValidatedTarget(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(resolved_ips),
    )


async def safe_fetch_http(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    allowlist_hosts: Sequence[str],
    allow_private_ips: bool = False,
    resolver: DNSResolver | None = None,
    max_redirects: int = 3,
    timeout_seconds: float = 10.0,
    client: httpx.AsyncClient | None = None,
) -> httpx.Response:
    """Execute an HTTP request while re-validating every redirect hop against SSRF rules."""
    current_url = url
    current_method = method.upper()
    current_body = body

    owns_client = client is None
    active_client = client or httpx.AsyncClient(follow_redirects=False, timeout=timeout_seconds)
    try:
        for hop in range(max_redirects + 1):
            validate_outbound_url(
                current_url,
                allowlist_hosts=allowlist_hosts,
                allow_private_ips=allow_private_ips,
                resolver=resolver,
            )
            response = await active_client.request(
                method=current_method,
                url=current_url,
                headers=headers,
                content=current_body,
                follow_redirects=False,
            )
            if response.status_code in {301, 302, 303, 307, 308} and "location" in response.headers:
                if hop >= max_redirects:
                    raise SSRFViolationError(
                        f"Exceeded maximum allowed HTTP redirects ({max_redirects})"
                    )
                next_location = response.headers["location"]
                current_url = urljoin(current_url, next_location)
                if response.status_code == 303:
                    current_method = "GET"
                    current_body = None
                continue
            return response
        raise SSRFViolationError(f"Exceeded maximum allowed HTTP redirects ({max_redirects})")
    finally:
        if owns_client:
            await active_client.aclose()
