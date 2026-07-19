FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1

COPY crawl4ai-mcp/pyproject.toml crawl4ai-mcp/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Chromium plus the system libraries Playwright needs (--with-deps), then
# Crawl4AI's own post-install (browser/db checks for its patchright path).
RUN uv run --no-sync playwright install --with-deps chromium \
    && uv run --no-sync crawl4ai-setup

COPY crawl4ai-mcp/src ./src
RUN uv sync --frozen --no-dev

EXPOSE 8081

CMD ["uv", "run", "--no-sync", "python", "-m", "crawlmcp.server"]
