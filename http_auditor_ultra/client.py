"""Async HTTP client: HTTP/2, retries with backoff, rate limiting, 429 handling.

All network failures degrade to ``None`` returns plus a logged warning — the
client never raises for ordinary network problems, so a scan of a flaky host
still produces a report.
"""

from __future__ import annotations

import asyncio
import logging
import random
import ssl

import httpx

from http_auditor_ultra._version import __version__
from http_auditor_ultra.config import AuditConfig

logger = logging.getLogger(__name__)

USER_AGENT = f"HTTP-Auditor-Ultra/{__version__} (+authorized-audit)"


def default_verify_context() -> ssl.SSLContext:
    """Default TLS context backed by the OS trust store."""
    context = ssl.create_default_context()
    context.check_hostname = False  # httpx performs hostname checks
    return context


def env_proxy_url() -> str | None:
    """Proxy URL from the standard environment variables, if any.

    Read manually (with ``trust_env=False`` everywhere) because httpx's own
    env parsing chokes on some real-world ``no_proxy`` lists, e.g. bracketed
    IPv6 entries.
    """
    import os

    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                "ALL_PROXY", "all_proxy"):
        value = os.environ.get(key)
        if value:
            return value
    return None


class AuditClient:
    """Thin, resilient wrapper around :class:`httpx.AsyncClient`."""

    def __init__(self, config: AuditConfig) -> None:
        self.config = config
        self._semaphore = asyncio.Semaphore(max(1, config.max_concurrent))
        if config.verify_ssl:
            # OS trust store (not just certifi) so locally installed CAs —
            # corporate proxies, private PKI — verify the way the OS expects.
            verify: ssl.SSLContext | bool = default_verify_context()
        else:
            verify = False
        self._client = httpx.AsyncClient(
            http2=True,
            trust_env=False,  # env proxies are read manually (see env_proxy_url)
            proxy=env_proxy_url(),
            verify=verify,
            follow_redirects=config.follow_redirects,
            timeout=httpx.Timeout(config.timeout),
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            limits=httpx.Limits(
                max_connections=max(10, config.max_concurrent * 2),
                max_keepalive_connections=config.max_concurrent,
            ),
        )

    async def __aenter__(self) -> "AuditClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool | None = None,
    ) -> httpx.Response | None:
        """Perform a request with retry/backoff; ``None`` on final failure."""
        attempts = max(1, self.config.max_retries)
        async with self._semaphore:
            for attempt in range(attempts):
                if self.config.rate_limit_delay > 0:
                    await asyncio.sleep(self.config.rate_limit_delay)
                try:
                    response = await self._client.request(
                        method,
                        url,
                        headers=headers,
                        follow_redirects=(
                            self.config.follow_redirects
                            if follow_redirects is None
                            else follow_redirects
                        ),
                    )
                except httpx.HTTPError as exc:
                    wait = self._backoff(attempt)
                    logger.warning("request failed (%s %s): %s", method, url, exc)
                    if attempt + 1 < attempts:
                        await asyncio.sleep(wait)
                        continue
                    return None
                if response.status_code == 429 and attempt + 1 < attempts:
                    wait = self._retry_after(response) or self._backoff(attempt)
                    logger.warning("rate limited by %s; backing off %.1fs", url, wait)
                    await asyncio.sleep(wait)
                    continue
                return response
        return None

    async def get(self, url: str, **kwargs: object) -> httpx.Response | None:
        return await self.request("GET", url, **kwargs)  # type: ignore[arg-type]

    async def head(self, url: str, **kwargs: object) -> httpx.Response | None:
        return await self.request("HEAD", url, **kwargs)  # type: ignore[arg-type]

    async def options(
        self, url: str, headers: dict[str, str] | None = None
    ) -> httpx.Response | None:
        return await self.request("OPTIONS", url, headers=headers)

    def _backoff(self, attempt: int) -> float:
        base = self.config.backoff_factor * (2**attempt)
        return base + random.uniform(0, 0.25 * base)

    @staticmethod
    def _retry_after(response: httpx.Response) -> float | None:
        value = response.headers.get("Retry-After")
        if value is None:
            return None
        try:
            return min(float(value), 30.0)
        except ValueError:
            return None
