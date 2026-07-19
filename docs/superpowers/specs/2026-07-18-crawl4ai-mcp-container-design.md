# Crawl4AI MCP Server Container — Design

Date: 2026-07-18
Status: Implemented (autonomous session — decisions recorded here in lieu of interactive approval)

## Purpose

The agent currently depends on Tavily (`TAVILY_API_KEY`) to extract content from
CVE reference URLs; without the key, research mode runs blind. This adds a
self-hosted Crawl4AI-based MCP server so reference URLs can be fetched with a
real headless browser (JavaScript-rendered advisories, vendor pages) with no
third-party API key.

## Approaches considered

1. **Official `unclecode/crawl4ai` image** — ships a REST API server with an
   `/mcp/sse` endpoint. Zero code, but heavyweight (full API surface, JWT/config
   machinery) and its MCP tool set is broader than needed.
2. **Purpose-built FastMCP server (chosen)** — a small package
   (`crawl4ai-mcp/`) mirroring the existing `mcp-server/` (vulnmcp) layout:
   uv-managed project, SSE transport, one focused tool. Full control of the
   Dockerfile so Playwright browser + system deps are explicitly installed.

Chosen: (2), for consistency with repo conventions and a minimal tool surface.

## Design

- **Package**: `crawl4ai-mcp/` with `src/crawlmcp/server.py` using
  `mcp.server.fastmcp.FastMCP`, SSE transport on `0.0.0.0:8081` (vulnmcp owns
  8080).
- **Tool**: `crawl_url(url: str) -> str` — fetches the page headlessly via
  `AsyncWebCrawler` and returns markdown. A single shared crawler instance is
  started lazily and reused across calls.
- **Dockerfile**: `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` base (same as
  vulnmcp), `uv sync --frozen`, then
  `playwright install --with-deps chromium` — this installs Chromium **and**
  the required system libraries (libnss3, libatk, libasound2, fonts, etc.) in
  the image, per the Playwright requirement.
- **Compose**: new `crawl4ai-mcp` service in `deploy/docker-compose.yml`,
  port 8081 bound to localhost, `shm_size: 1g` (Chromium is unstable with the
  default 64 MB `/dev/shm`).

## Error handling

Failed crawls return a `Crawl failed: <reason>` string rather than raising, so
the agent's LLM sees the failure and can fall back (e.g., to Tavily) instead of
the tool call erroring out.

## Agent wiring (implemented)

- `runner.build_tools` registers a second `crawler` server
  (`CRAWL_MCP_SERVER_URL`, default `http://crawl4ai-mcp:8081/sse`).
- Crawler tools load only in research mode, in a try/except: an unreachable
  crawler logs a warning and degrades research (like the missing-Tavily path)
  instead of failing the whole agent. `vulndata` remains required.
- Compose: agent gets `CRAWL_MCP_SERVER_URL` and `depends_on: crawl4ai-mcp`.

## Security consideration

`crawl_url` fetches whatever URL the model requests, and the crawler sits on
the internal compose network — a prompt-injected agent could aim it at
internal services (e.g. `mcp-server:8080`, cloud metadata). Accepted for now;
mitigations if needed: egress-only network for the crawler, or a private/link-
local address deny-list inside `crawl_url`.

## Out of scope (follow-ups)

- Helm templates for the new service.
- Caching, robots.txt policy, and depth crawling.

## Testing

- `docker build` succeeds from repo root context (verified 2026-07-18).
- `crawl4ai-mcp/smoke_test.py`: connects over SSE, asserts `crawl_url` is
  listed, crawls a live page, asserts non-empty markdown (verified against
  example.com and an NVD CVE page).
