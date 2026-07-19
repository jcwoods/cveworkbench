# Chainguard multi-stage container images — Design

Date: 2026-07-19
Status: Implemented (autonomous session — decisions recorded here in lieu of interactive approval)

## Purpose

Move all three service images (agent, mcp-server, crawl4ai-mcp) off the
`ghcr.io/astral-sh/uv:python3.12-bookworm-slim` base onto Chainguard's
low-CVE Wolfi images, and split each build into a build stage and a runtime
stage so build tooling (uv, compilers) never ships in the runtime layer.

## Base images

Chainguard `python:latest` is **Python 3.14.6** on glibc/Wolfi, runs as
nonroot (uid 65532), entrypoint `/usr/bin/python`. Our `uv.lock`s already
resolved under 3.14, so no dependency changes were needed.

- `cgr.dev/chainguard/python:latest-dev` (708 MB) — has `apk` + a shell +
  compiler toolchain. Build stage only.
- `cgr.dev/chainguard/python:latest` (66 MB) — distroless: no apk, shell, or
  build tools. Runtime stage for the pure-Python services.
- `cgr.dev/chainguard/wolfi-base` (16 MB) — minimal Wolfi with apk. Runtime
  base for crawl4ai, which needs OS libraries the distroless image lacks.

`uv` is not in the Chainguard images and its dedicated image is access-gated,
so the build stage does `apk add --no-cache uv`.

## Pattern (agent, mcp-server)

```
build   : python:latest-dev  → apk add uv → uv sync --frozen --no-dev
runtime : python:latest       → COPY .venv + src from build; run venv python
```

- `UV_PYTHON_DOWNLOADS=0` + `UV_PYTHON=/usr/bin/python3.14` pin the venv to the
  system interpreter. The venv's `python` symlink targets `/usr/bin/python3.14`,
  which exists in the runtime stage (same Chainguard python version), so the
  copied venv works without uv present.
- Base entrypoint is `/usr/bin/python`; each image overrides `ENTRYPOINT` to
  `/app/.venv/bin/python -m <module>` so the venv's packages are used.
- Files are `COPY --chown=65532:65532` so the nonroot runtime user can read
  them.
- mcp-server: `/data` (KEV cache) is created in the build stage and copied with
  `--chown=65532:65532`; a named volume inherits that ownership on first mount,
  so the nonroot process can write `kev.sqlite`. Verified: 1.5 MB cache written
  to a mounted volume.

## crawl4ai-mcp (the hard case)

A headless browser needs OS-level shared libraries (nss, mesa/gbm, pango,
cairo, atk/at-spi, cups, alsa, the libX* set, fonts…) that the distroless
runtime does not carry, so the runtime must have apk.

Decisions:

- **Runtime base is `wolfi-base` (16 MB) + `apk add python-3.14` + the browser
  libs**, not `python:latest-dev` (708 MB). Using the dev image as a runtime
  would have re-introduced the 708 MB compiler toolchain — the very thing the
  multi-stage split removes — and produced a **2.15 GB** image. wolfi-base
  yields **1.51 GB**. The apk `python-3.14` interpreter matches the build
  stage's version and provides the stdlib C-extensions crawl4ai needs
  (sqlite3, ssl, ctypes — verified).
- **Lean lib set, not `apk add chromium`.** The Wolfi `chromium` package pulls
  Qt5/Qt6 + full mesa (~1.7 GiB, 217 packages) because it is the full desktop
  browser. The headless shell only needs the curated list in the Dockerfile.
- **Headless shell only.** `playwright install chromium` downloads the full
  browser (379 MB) *and* the headless shell (261 MB); Crawl4AI/patchright
  launches only the headless shell in headless mode (verified by deleting the
  full browser and re-crawling), so the Dockerfile installs
  `chromium-headless-shell` alone.
- **No `--with-deps`.** That path shells out to Debian `apt` and fails on
  Wolfi; the libraries come from `apk` in the runtime stage instead.
- `PLAYWRIGHT_BROWSERS_PATH=/app/pw-browsers` puts the browser in a copyable,
  nonroot-readable location. `HOME=/tmp` gives Crawl4AI a writable base dir for
  its cache under the nonroot user.
- No `server.py` change: Crawl4AI's `BrowserConfig` has no executable-path
  passthrough (only Playwright branded `channel`s), so pointing it at a Wolfi
  system chromium was rejected in favour of its own managed browser.

## Results (image sizes)

| service       | bookworm (before) | chainguard (after) |
|---------------|-------------------|--------------------|
| agent         | 303 MB            | 190 MB             |
| mcp-server    | 218 MB            | 104 MB             |
| crawl4ai-mcp  | 1.97 GB           | 1.51 GB            |

## Testing

- All three images build from the repo-root context.
- mcp-server: MCP SSE client lists all four tools, live `get_epss` lookup,
  KEV catalog refresh (1 647 entries) written to a nonroot-owned volume.
- agent: serves HTTP (`/docs` → 200) under a dummy token.
- crawl4ai-mcp: MCP SSE client lists `crawl_url`; crawled example.com and the
  JavaScript-rendered NVD page for CVE-2021-44228 — Chromium launches with the
  lean lib set.

## Follow-ups / not done

- The crawl4ai venv (816 MB: scipy/numpy/litellm/nltk pulled by Crawl4AI, plus
  duplicate playwright+patchright drivers ~274 MB) dominates the remaining
  size; trimming it would mean pruning Crawl4AI's own dependencies and is out
  of scope.
- Helm image references/tags unchanged; update if the registry/tag scheme
  changes.
