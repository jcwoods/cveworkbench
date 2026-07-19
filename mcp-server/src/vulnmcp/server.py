"""FastMCP server exposing vulnerability data tools over SSE (unauthenticated)."""
import asyncio
import logging
import os
from contextlib import asynccontextmanager

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .clients import epss, ghsa, nvd, osv
from .http import NotFoundError
from .kev import KevCache, parse_interval
from .tracing import setup_logging, traced

log = logging.getLogger("vulnmcp.server")

_http: httpx.AsyncClient | None = None
_kev: KevCache | None = None


def configure(http_client: httpx.AsyncClient, kev_cache: KevCache) -> None:
    global _http, _kev
    _http = http_client
    _kev = kev_cache


async def _kev_refresh_loop(interval: int) -> None:
    while True:
        age = _kev.age_seconds()
        if age is None or age >= interval:
            try:
                count = await _kev.refresh(_http)
                log.info("KEV catalog refreshed: %d entries", count)
            except Exception:
                log.warning("KEV refresh failed; serving existing cache", exc_info=True)
        await asyncio.sleep(min(interval, 60))


_kev_task: asyncio.Task | None = None


async def _ensure_started() -> None:
    """Create process-wide resources exactly once.

    FastMCP enters the lifespan PER SSE CONNECTION, and MCP clients open a new
    connection per tool call — so the lifespan must be idempotent and must
    never tear anything down on exit, or one connection's teardown closes the
    shared HTTP client mid-use for every other connection. No await occurs
    between the check and the assignment, so concurrent enters cannot race.
    """
    global _kev_task
    if _http is None:
        configure(
            httpx.AsyncClient(timeout=30),
            KevCache(os.environ.get("KEV_DB_PATH", "/data/kev.sqlite")),
        )
    if _kev_task is None or _kev_task.done():
        interval = parse_interval(os.environ.get("KEV_REFRESH_INTERVAL", "12h"))
        _kev_task = asyncio.create_task(_kev_refresh_loop(interval))


@asynccontextmanager
async def _lifespan(server):
    await _ensure_started()
    yield {}


def _transport_security() -> TransportSecuritySettings:
    """Host-header validation policy.

    This server is unauthenticated by design and reached via its service name
    (e.g. Host: mcp-server:8080), which FastMCP's localhost-only default
    rejects with 421. Set MCP_ALLOWED_HOSTS (comma-separated, ':*' port
    wildcards allowed) to re-enable DNS-rebinding protection with an explicit
    allowlist.
    """
    allowed = os.environ.get("MCP_ALLOWED_HOSTS", "")
    hosts = [h.strip() for h in allowed.split(",") if h.strip()]
    if hosts:
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts
        )
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


# Host/port must be set at construction: FastMCP decides its transport-security
# defaults from the host it sees here, so mutating settings later is too late.
mcp = FastMCP(
    "vuln-data",
    lifespan=_lifespan,
    host=os.environ.get("MCP_HOST", "0.0.0.0"),
    port=int(os.environ.get("MCP_PORT", "8080")),
    transport_security=_transport_security(),
)


async def _lookup(fn, vuln_id: str) -> tuple[dict | None, bool]:
    """Returns (result, errored): a clean upstream 404 is (None, False); any
    other failure is (None, True) so callers can distinguish 'missing' from
    'lookup broken'."""
    try:
        return await fn(_http, vuln_id), False
    except NotFoundError:
        return None, False
    except Exception as exc:
        log.warning("lookup via %s failed: %s", fn.__module__, exc)
        return None, True


@traced("tool.get_vulnerability")
async def _get_vulnerability(vuln_id: str) -> dict:
    vid = vuln_id.strip()
    if vid.upper().startswith("CVE-"):
        vid = vid.upper()
        primary, secondary = nvd.get_cve, osv.get_vuln
    elif vid.upper().startswith("GHSA-"):
        vid = "GHSA-" + vid[5:].lower()
        primary, secondary = ghsa.get_advisory, osv.get_vuln
    else:
        return {"error": f"unrecognized identifier format: {vuln_id!r} (expected CVE-* or GHSA-*)"}
    result, errored = await _lookup(primary, vid)
    if result is None:
        fallback, fallback_errored = await _lookup(secondary, vid)
        result = fallback
        errored = errored or fallback_errored
    if result:
        return result
    if errored:
        # A "not found" verdict here would be a lie the triage model repeats.
        return {
            "error": f"lookup for {vid} failed due to upstream or internal errors; "
            "this does NOT mean the vulnerability is missing — retry later"
        }
    return {"error": f"{vid} not found in NVD, GHSA, or OSV"}


@traced("tool.search_by_date_range")
async def _search_by_date_range(source: str, start_date: str, end_date: str, date_type: str) -> list | dict:
    if date_type not in ("published", "modified"):
        return {"error": f"date_type must be 'published' or 'modified', got {date_type!r}"}
    if source == "nvd":
        return await nvd.search(_http, start_date, end_date, date_type)
    if source == "ghsa":
        return await ghsa.search(_http, start_date, end_date, date_type)
    if source == "osv":
        return {"error": "OSV does not support date-range queries; use source 'nvd' or 'ghsa'"}
    return {"error": f"unknown source {source!r} (expected nvd, ghsa, or osv)"}


@traced("tool.get_epss")
async def _get_epss(cve_ids: list[str]) -> list[dict]:
    return await epss.get_scores(_http, cve_ids)


@traced("tool.get_kev")
async def _get_kev(cve_id: str | None) -> dict:
    return _kev.lookup(cve_id) if cve_id else _kev.summary()


@mcp.tool()
async def get_vulnerability(vuln_id: str) -> dict:
    """Fetch one vulnerability by CVE or GHSA identifier. Returns normalized JSON
    (description, severity/CVSS, CWEs, affected packages/CPEs, references)."""
    return await _get_vulnerability(vuln_id)


@mcp.tool()
async def search_by_date_range(
    source: str, start_date: str, end_date: str, date_type: str = "published"
) -> list | dict:
    """Search vulnerabilities by date range. source: nvd|ghsa. date_type:
    published|modified. Dates are YYYY-MM-DD."""
    return await _search_by_date_range(source, start_date, end_date, date_type)


@mcp.tool()
async def get_epss(cve_ids: list[str]) -> list[dict]:
    """Fetch EPSS exploit-probability scores and percentiles for a list of CVE ids."""
    return await _get_epss(cve_ids)


@mcp.tool()
async def get_kev(cve_id: str | None = None) -> dict:
    """Check the CISA Known Exploited Vulnerabilities catalog (local cache).
    With cve_id: that entry or listed=false. Without: catalog summary."""
    return await _get_kev(cve_id)


def main() -> None:
    setup_logging()
    nvd_warning = nvd.token_format_warning()
    if nvd_warning:
        log.warning(nvd_warning)
    log.info("starting vuln-data MCP server (SSE) on %s:%s", mcp.settings.host, mcp.settings.port)
    mcp.run(transport="sse")


if __name__ == "__main__":
    main()
