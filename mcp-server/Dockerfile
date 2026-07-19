# syntax=docker/dockerfile:1
# --- build stage: resolve the venv with uv, then discard build tooling ---
FROM cgr.dev/chainguard/python:latest-dev AS build
USER root
RUN apk add --no-cache uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PYTHON=/usr/bin/python3.14

COPY mcp-server/pyproject.toml mcp-server/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY mcp-server/src ./src
RUN uv sync --frozen --no-dev

# Prepare the KEV cache dir owned by the runtime user (distroless has no
# shell/chown, and a named volume inherits this ownership on first mount).
RUN mkdir -p /data

# --- runtime stage: distroless, no uv/apk/shell, runs as nonroot ---
FROM cgr.dev/chainguard/python:latest AS runtime
WORKDIR /app

COPY --from=build --chown=65532:65532 /app/.venv /app/.venv
COPY --from=build --chown=65532:65532 /app/src /app/src
COPY --from=build --chown=65532:65532 /data /data

VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/python", "-m", "vulnmcp.server"]
