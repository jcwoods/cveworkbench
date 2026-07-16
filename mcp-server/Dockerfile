FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1

COPY mcp-server/pyproject.toml mcp-server/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY mcp-server/src ./src
RUN uv sync --frozen --no-dev

VOLUME /data
EXPOSE 8080

CMD ["uv", "run", "--no-sync", "python", "-m", "vulnmcp.server"]
