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

COPY agent/pyproject.toml agent/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY agent/src ./src
RUN uv sync --frozen --no-dev

# --- runtime stage: distroless, no uv/apk/shell, runs as nonroot ---
FROM cgr.dev/chainguard/python:latest AS runtime
WORKDIR /app

# The venv's interpreter symlink targets /usr/bin/python3.14, which exists in
# this stage (same Chainguard python version as the build stage).
COPY --from=build --chown=65532:65532 /app/.venv /app/.venv
COPY --from=build --chown=65532:65532 /app/src /app/src
COPY agent/prompts /app/prompts

EXPOSE 8000
ENTRYPOINT ["/app/.venv/bin/python", "-m", "cveagent.app"]
