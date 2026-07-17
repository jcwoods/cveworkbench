"""Traced HTTP JSON fetching with retry/backoff for upstream vulnerability APIs."""
import asyncio
import logging
import time

import httpx

log = logging.getLogger("vulnmcp.http")

RETRY_STATUSES = {429, 500, 502, 503, 504}


class UpstreamError(Exception):
    """An upstream API call failed after retries."""


class NotFoundError(UpstreamError):
    """The upstream API returned 404 for the requested resource."""


async def fetch_json(client, url, *, params=None, headers=None, retries=3, backoff=1.0):
    last_status = None
    for attempt in range(retries + 1):
        start = time.perf_counter()
        try:
            resp = await client.get(url, params=params, headers=headers)
        except httpx.TransportError as exc:
            log.warning("GET %s transport error attempt=%d: %r", url, attempt, exc)
            if attempt == retries:
                raise UpstreamError(f"GET {url}: {exc}") from exc
            await asyncio.sleep(backoff * 2**attempt)
            continue
        duration_ms = (time.perf_counter() - start) * 1000
        log.info("GET %s status=%d duration_ms=%.1f", url, resp.status_code, duration_ms)
        last_status = resp.status_code
        if resp.status_code == 404:
            raise NotFoundError(f"GET {url}: 404")
        if resp.status_code in RETRY_STATUSES and attempt < retries:
            await asyncio.sleep(backoff * 2**attempt)
            continue
        if resp.status_code >= 400:
            raise UpstreamError(f"GET {url}: {resp.status_code}")
        if log.isEnabledFor(logging.DEBUG):
            log.debug("GET %s response=%s", url, resp.text[:2000])
        return resp.json()
    raise UpstreamError(f"GET {url}: {last_status} after {retries + 1} attempts")
