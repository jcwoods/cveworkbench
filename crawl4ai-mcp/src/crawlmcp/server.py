"""FastMCP server exposing Crawl4AI headless-browser crawling over SSE (unauthenticated)."""
import asyncio
import logging
import os

from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

log = logging.getLogger("crawlmcp.server")

_crawler: AsyncWebCrawler | None = None
_crawler_lock = asyncio.Lock()


async def _get_crawler() -> AsyncWebCrawler:
    """Create the process-wide browser exactly once.

    MCP clients open a new SSE connection per tool call, so nothing here may be
    tied to connection lifecycle — the browser is started lazily on first use
    and never torn down (same shared-resource rule as vulnmcp's _ensure_started).
    """
    global _crawler
    async with _crawler_lock:
        if _crawler is None:
            crawler = AsyncWebCrawler(config=BrowserConfig(headless=True))
            await crawler.start()
            _crawler = crawler
    return _crawler


def _transport_security() -> TransportSecuritySettings:
    """Host-header validation policy.

    Reached via its service name (e.g. Host: crawl4ai-mcp:8081), which
    FastMCP's localhost-only default rejects with 421. Set MCP_ALLOWED_HOSTS
    (comma-separated, ':*' port wildcards allowed) to re-enable DNS-rebinding
    protection with an explicit allowlist.
    """
    allowed = os.environ.get("MCP_ALLOWED_HOSTS", "")
    hosts = [h.strip() for h in allowed.split(",") if h.strip()]
    if hosts:
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts
        )
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


mcp = FastMCP(
    "crawl4ai",
    host=os.environ.get("MCP_HOST", "0.0.0.0"),
    port=int(os.environ.get("MCP_PORT", "8081")),
    transport_security=_transport_security(),
)


@mcp.tool()
async def crawl_url(url: str) -> str:
    """Fetch a web page with a headless browser (JavaScript rendered) and return
    its content as markdown. Use for CVE reference URLs, advisories, and vendor
    pages that plain HTTP fetches cannot render."""
    crawler = await _get_crawler()
    try:
        result = await crawler.arun(
            url=url, config=CrawlerRunConfig(cache_mode=CacheMode.BYPASS)
        )
    except Exception as exc:
        log.warning("crawl of %s raised: %s", url, exc)
        return f"Crawl failed: {exc}"
    if not result.success:
        # Return the failure as text so the model can fall back to another
        # source instead of the tool call erroring out.
        return f"Crawl failed: {result.error_message}"
    return str(result.markdown)


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    log.info("starting crawl4ai MCP server (SSE) on %s:%s", mcp.settings.host, mcp.settings.port)
    mcp.run(transport="sse")


if __name__ == "__main__":
    main()
