FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1

COPY agent/pyproject.toml agent/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY agent/src ./src
RUN uv sync --frozen --no-dev

COPY agent/prompts /app/prompts

EXPOSE 8000

CMD ["uv", "run", "--no-sync", "python", "-m", "cveagent.app"]
