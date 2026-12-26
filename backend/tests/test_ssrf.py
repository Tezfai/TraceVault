"""Unit tests for SSRF-hardened URL validation and redirect-hop re-validation."""

from __future__ import annotations

import httpx
import pytest

from tracevault.gateway.ssrf import (
    HostNotAllowlistedError,
    SSRFViolationError,
    is_blocked_ip,
    safe_fetch_http,
    validate_outbound_url,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",  # noqa: S104
        "::1",
        "fe80::1",
        "fd00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_blocked_ip_ranges(ip: str) -> None:
    assert is_blocked_ip(ip) is True


def test_public_ip_allowed() -> None:
    assert is_blocked_ip("93.184.216.34") is False
    assert is_blocked_ip("2606:2800:220:1:248:1893:25c8:1946") is False


def test_default_deny_empty_allowlist_and_wildcard_matching() -> None:
    with pytest.raises(HostNotAllowlistedError):
        validate_outbound_url(
            "https://api.example.com/v1",
            allowlist_hosts=(),
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    with pytest.raises(HostNotAllowlistedError):
        validate_outbound_url(
            "https://notexample.com/v1",
            allowlist_hosts=("*.example.com",),
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    target = validate_outbound_url(
        "https://api.example.com/v1",
        allowlist_hosts=("*.example.com",),
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert target.hostname == "api.example.com"
    assert target.resolved_ips == ("93.184.216.34",)


def test_disallowed_schemes_and_embedded_credentials_rejected() -> None:
    with pytest.raises(SSRFViolationError, match="Disallowed URL scheme"):
        validate_outbound_url("file:///etc/passwd", allowlist_hosts=("localhost",))

    with pytest.raises(SSRFViolationError, match="Embedded URL credentials"):
        validate_outbound_url(
            "https://user:pass@api.example.com/v1",
            allowlist_hosts=("api.example.com",),
            resolver=lambda _h, _p: ["93.184.216.34"],
        )


def test_post_dns_private_ip_blocked() -> None:
    with pytest.raises(SSRFViolationError, match="restricted IP"):
        validate_outbound_url(
            "https://rebind.example.com/secret",
            allowlist_hosts=("rebind.example.com",),
            resolver=lambda _h, _p: ["169.254.169.254"],
        )


async def test_redirect_to_metadata_or_loopback_blocked() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/start":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, text="should never reach metadata")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(SSRFViolationError):
            await safe_fetch_http(
                "GET",
                "https://api.example.com/start",
                allowlist_hosts=("api.example.com", "169.254.169.254"),
                resolver=lambda h, _p: (
                    ["93.184.216.34"] if h == "api.example.com" else ["169.254.169.254"]
                ),
                client=client,
            )


async def test_redirect_between_allowlisted_public_hosts_succeeds() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/old":
            return httpx.Response(302, headers={"Location": "https://api.example.com/new"})
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        resp = await safe_fetch_http(
            "GET",
            "https://api.example.com/old",
            allowlist_hosts=("api.example.com",),
            resolver=lambda _h, _p: ["93.184.216.34"],
            client=client,
        )
        assert resp.status_code == 200
        assert resp.json() == {"ok": True}
