"""Tests for the async client using respx (no live network)."""

import httpx
import respx

from http_auditor_ultra.client import AuditClient
from http_auditor_ultra.config import AuditConfig


def _config(**overrides) -> AuditConfig:
    base = dict(max_retries=3, backoff_factor=0.0, rate_limit_delay=0.0,
                timeout=5.0)
    base.update(overrides)
    return AuditConfig(**base)


@respx.mock
async def test_get_success():
    respx.get("https://example.com/").mock(
        return_value=httpx.Response(200, text="ok"))
    async with AuditClient(_config()) as client:
        response = await client.get("https://example.com/")
    assert response is not None and response.status_code == 200


@respx.mock
async def test_get_429_then_success():
    route = respx.get("https://example.com/")
    route.side_effect = [
        httpx.Response(429, headers={"Retry-After": "0"}),
        httpx.Response(200, text="ok"),
    ]
    async with AuditClient(_config()) as client:
        response = await client.get("https://example.com/")
    assert response is not None and response.status_code == 200
    assert route.call_count == 2


@respx.mock
async def test_get_failure_returns_none():
    respx.get("https://example.com/").mock(
        side_effect=httpx.ConnectError("boom"))
    async with AuditClient(_config(max_retries=2)) as client:
        response = await client.get("https://example.com/")
    assert response is None
