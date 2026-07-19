# syntax=docker/dockerfile:1
# --- build stage: resolve the venv + download the Playwright browser ---
FROM cgr.dev/chainguard/python:latest-dev AS build
USER root
RUN apk add --no-cache uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PYTHON=/usr/bin/python3.14 \
    PLAYWRIGHT_BROWSERS_PATH=/app/pw-browsers

COPY crawl4ai-mcp/pyproject.toml crawl4ai-mcp/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Download only the Chromium headless shell into an app-local path we can copy
# (and that the nonroot runtime user can read). This is the binary Crawl4AI
# launches in headless mode — the full `chromium` browser adds ~380 MB that is
# never used. No --with-deps: that path is apt-based (Debian) and fails on
# Wolfi; the shared libraries are supplied via apk in the runtime stage.
RUN uv run --no-sync playwright install chromium-headless-shell

COPY crawl4ai-mcp/src ./src
RUN uv sync --frozen --no-dev

# --- runtime stage: minimal Wolfi (Chainguard) + python + Chromium's libs ---
# A browser needs OS-level libs the distroless python:latest lacks, so we need a
# base with apk. python:latest-dev has apk but carries a 708 MB compiler
# toolchain; wolfi-base is 16 MB, so we start there and apk-add just the Python
# interpreter and the browser's shared libraries. `apk add chromium` would drag
# in Qt5/Qt6 + full mesa (~1.7 GiB); the headless shell only needs this lean
# set. uv and the build toolchain never reach the runtime image.
FROM cgr.dev/chainguard/wolfi-base:latest AS runtime
RUN apk add --no-cache \
        python-3.14 \
        nss \
        glib \
        at-spi2-core \
        cups-libs \
        mesa \
        libxcb \
        libx11 \
        libxext \
        libxkbcommon \
        libxcomposite \
        libxdamage \
        libxrandr \
        libxfixes \
        alsa-lib \
        pango \
        cairo \
        dbus-libs \
        expat \
        fontconfig \
        freetype \
        font-opensans \
    && rm -rf /var/cache/apk/*

WORKDIR /app
ENV PLAYWRIGHT_BROWSERS_PATH=/app/pw-browsers \
    HOME=/tmp

COPY --from=build --chown=65532:65532 /app/.venv /app/.venv
COPY --from=build --chown=65532:65532 /app/src /app/src
COPY --from=build --chown=65532:65532 /app/pw-browsers /app/pw-browsers

USER 65532
EXPOSE 8081
ENTRYPOINT ["/app/.venv/bin/python", "-m", "crawlmcp.server"]
