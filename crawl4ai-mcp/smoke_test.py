"""Smoke test for the crawl4ai-mcp container: connect over SSE, list tools,
and crawl a live page.

Usage (container must be running and published on 127.0.0.1:8081):
    docker run -d --name crawl4ai-mcp-smoke -p 127.0.0.1:8081:8081 \
        --shm-size=1g cveworkbench-crawl4ai-mcp:dev
    uv run --no-project --with mcp python smoke_test.py [url]
"""
import asyncio
import os
import sys

from mcp import ClientSession
from mcp.client.sse import sse_client

SERVER_URL = os.environ.get("CRAWL_MCP_SERVER_URL", "http://127.0.0.1:8081/sse")


async def main() -> None:
    url = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    async with sse_client(SERVER_URL) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            print("tools:", names)
            assert "crawl_url" in names, f"crawl_url missing from {names}"
            result = await session.call_tool("crawl_url", {"url": url})
            text = result.content[0].text
            assert not text.startswith("Crawl failed"), text
            assert len(text) > 0, "empty markdown returned"
            print(f"OK: crawled {url}, {len(text)} chars of markdown")
            print(text[:300])


asyncio.run(main())
