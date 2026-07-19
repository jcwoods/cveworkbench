# CVE Workbench

CVE Workbench is an agentic vulnerability triage and research application. It ships as a desktop app (Electron + React) backed by three services: an LLM-driven orchestrator that runs a LangGraph ReAct agent, an MCP server that gives that agent normalized, cached access to public vulnerability data, and a headless-browser MCP server that fetches and renders arbitrary reference URLs. The app supports two workflows: **research mode**, where you hand it a single CVE or GHSA identifier and get back a deep-dive analysis (description, severity, exploitation status, affected packages, and links and context pulled from the live web — reference pages are rendered with a headless browser, and, with a Tavily key configured, supplemented by web search); and **triage mode**, where you paste a list of identifiers and get back a single prioritized table (severity, EPSS score, KEV status, and a short rationale per entry) suitable for deciding what to patch first.

## Architecture

Four components talk to each other over HTTP/SSE. The Electron UI never talks to upstream vulnerability sources or the LLM directly — everything goes through the agent, which is the only component holding API credentials for OpenRouter and Tavily.

```
Electron UI  ──HTTP+SSE (bearer)──▶  agent :8000  ──MCP/SSE──▶  mcp-server    :8080  ──▶  NVD / GHSA / OSV / EPSS / KEV
                                        │         ──MCP/SSE──▶  crawl4ai-mcp  :8081  ──▶  headless Chromium ──▶ reference URLs
                                        │
                                        └──▶ OpenRouter (LLM) + Tavily (research mode)
```

- **`frontend/`** — Electron + React desktop app with a Chrome-style tab strip. The `+` button opens a launcher tab for single-CVE research or list-based triage; each analysis creates a new tab that persists across restarts. The gear button opens Settings (host/port/TLS/bearer token/model cost) as a singleton; the `×` closes individual tabs. Completed results are cached indefinitely; activating a tab older than 24 hours automatically re-runs it. Each research or triage tab includes an explicit Re-run button. Research output streams live over SSE and can be exported to PDF; triage output is a prioritized table where each priority badge shows its rationale as a tooltip and each row includes the reasoning for its prioritization. Settings includes a Model cost drop-down (High Cost (Claude Sonnet 4.5) / Medium Cost (Google Gemini 2.5 Pro) / Low Cost (DeepSeek-R1)) that is sent per request to override the agent's default LLM_MODEL.
- **`agent/`** — FastAPI service on port 8000. Exposes `POST /api/research` and `POST /api/triage`, both protected by a bearer token and both returning `EventSourceResponse` streams of `status` / `token` / `tool_call` / `result` / `error` events. Internally it builds a LangGraph ReAct agent (`langchain.agents.create_agent`) wired to the MCP servers' tools via `langchain-mcp-adapters`, plus Tavily search/extract tools in research mode, and streams the run's intermediate steps and final answer back to the client. Research mode also gains the crawler's `crawl_url` tool; if the crawler is unreachable, research degrades gracefully rather than failing.
- **`mcp-server/`** — FastMCP server on port 8080, exposed over SSE, with no auth of its own; it is unauthenticated by design and reachable by the agent over the internal Docker/Kubernetes network, and in the Compose deployment its published port is bound to localhost only (`127.0.0.1:8080`), not exposed on all host interfaces. It exposes four tools — `get_vulnerability`, `search_by_date_range`, `get_epss`, `get_kev` — backed by clients for NVD, GHSA, OSV, and EPSS, plus a locally cached, periodically refreshed copy of the CISA KEV catalog in SQLite.
- **`crawl4ai-mcp/`** — FastMCP server on port 8081, exposed over SSE, unauthenticated by design like the mcp-server and likewise bound to localhost only (`127.0.0.1:8081`) under Compose. It exposes a single tool, `crawl_url`, which renders a page with a headless Chromium (via [Crawl4AI](https://github.com/unclecode/crawl4ai)/Playwright) and returns it as markdown — used in research mode to read JavaScript-rendered advisories and vendor pages that a plain HTTP fetch cannot. Failed crawls return an error string rather than raising, so the agent can fall back to other sources. Only wired into Compose today (see the Helm section).

## Configuration

All configuration is via environment variables.

### mcp-server

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_HOST` | `0.0.0.0` | Interface the SSE server binds to. |
| `MCP_PORT` | `8080` | Port the SSE server listens on. |
| `MCP_ALLOWED_HOSTS` | *(unset)* | Comma-separated Host-header allowlist (`:*` port wildcards allowed). When set, DNS-rebinding protection is enabled with this allowlist; when unset, host validation is disabled so internal clients can connect via the service name. |
| `KEV_DB_PATH` | `/data/kev.sqlite` | Path to the SQLite file backing the local CISA KEV cache. |
| `KEV_REFRESH_INTERVAL` | `12h` | How often the KEV catalog is re-fetched (accepts durations like `30m`, `12h`, `1d`). |
| `NVD_API_TOKEN` | unset | Optional NIST NVD API key; sent as the `apiKey` header when set, raising NVD's rate limits. |
| `LOG_LEVEL` | `INFO` | Log verbosity. |

### agent

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_HOST` | `0.0.0.0` | Interface the FastAPI server binds to. |
| `AGENT_PORT` | `8000` | Port the FastAPI server listens on. |
| `AGENT_BEARER_TOKEN` | randomly generated | Bearer token required on `/api/research` and `/api/triage`. If unset, a token is generated at startup and logged — copy it into the Electron app's Settings. |
| `OPENROUTER_API_TOKEN` | **required** | API key for the OpenRouter LLM provider; the agent fails to start without it (when `LLM_PROVIDER=openrouter`). |
| `TAVILY_API_KEY` | unset | Enables `TavilyExtract`/`TavilySearch` tools in research mode. Without it, research mode runs on MCP tools alone. |
| `LLM_PROVIDER` | `openrouter` | Selects the registered LLM provider backend. |
| `LLM_MODEL` | `anthropic/claude-sonnet-4.5` | Model id passed to the provider (OpenRouter model slug). |
| `MCP_SERVER_URL` | `http://mcp-server:8080/sse` | SSE URL of the mcp-server the agent connects to for vulnerability-data tools. |
| `CRAWL_MCP_SERVER_URL` | `http://crawl4ai-mcp:8081/sse` | SSE URL of the crawl4ai-mcp server providing the `crawl_url` tool in research mode. Unreachable at run start is non-fatal — research proceeds without it. |
| `PROMPTS_DIR` | `/app/prompts` | Directory containing `cve-analyzer.md` and `cve-triage.md`, the system prompts for research and triage mode. |
| `LANGFUSE_HOST` | *(unset)* | Base URL of a self-hosted Langfuse server for run tracing. |
| `LANGFUSE_PUBLIC_KEY` | *(unset)* | Langfuse project public key; tracing is enabled only when this and the secret key are both set. |
| `LANGFUSE_SECRET_KEY` | *(unset)* | Langfuse project secret key. |
| `LOG_LEVEL` | `INFO` | Log verbosity. |

### crawl4ai-mcp

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_HOST` | `0.0.0.0` | Interface the SSE server binds to. |
| `MCP_PORT` | `8081` | Port the SSE server listens on. |
| `MCP_ALLOWED_HOSTS` | *(unset)* | Comma-separated Host-header allowlist (`:*` port wildcards allowed). When set, DNS-rebinding protection is enabled; when unset, host validation is disabled so the agent can connect via the service name. |
| `LOG_LEVEL` | `INFO` | Log verbosity. |

Chromium needs more than the default 64 MB of shared memory; the Compose service sets `shm_size: 1g` for this reason. The browser and its libraries are baked into the image, so no runtime download is required.

## Local development

Each backend is a standalone `uv`-managed Python project; the frontend is a standard `npm` project. The `mcp-server` and `agent` projects have `pytest` suites (`crawl4ai-mcp` ships a container smoke test, `crawl4ai-mcp/smoke_test.py`).

```bash
# mcp-server
cd mcp-server && uv sync && uv run pytest

# agent
cd ../agent && uv sync && uv run pytest

# frontend
cd ../frontend && npm install && npm run dev
```

To run the backends locally (outside Docker) so the Electron app has something to talk to:

```bash
# terminal 1 — mcp-server
cd mcp-server
KEV_DB_PATH=/tmp/kev.sqlite uv run python -m vulnmcp.server

# terminal 2 — agent
cd agent
PROMPTS_DIR=./prompts MCP_SERVER_URL=http://localhost:8080/sse \
  CRAWL_MCP_SERVER_URL=http://localhost:8081/sse \
  OPENROUTER_API_TOKEN=<your-key> uv run python -m cveagent.app
```

The crawl4ai-mcp server is optional for local development — research mode runs without it (the agent logs a warning and skips `crawl_url`). To run it too, install its browser once and start it in a third terminal:

```bash
# terminal 3 — crawl4ai-mcp (optional; enables crawl_url in research mode)
cd crawl4ai-mcp
uv sync && uv run playwright install chromium-headless-shell
uv run python -m crawlmcp.server
```

The agent logs its bearer token at startup (`agent bearer token (send as 'Authorization: Bearer <token>'): ...`); paste that value, along with host `localhost` and port `8000`, into the Electron app's Settings view and use "Test connection" to verify.

### Container images

All three backend images are multi-stage builds on [Chainguard](https://www.chainguard.dev/) Wolfi bases (Python 3.14): a `python:latest-dev` build stage resolves the `uv` virtualenv, and the runtime stage carries no build tooling — distroless `python:latest` for the agent and mcp-server, and `wolfi-base` plus the Chromium headless shell's shared libraries for crawl4ai-mcp. Because the bases roll forward frequently, always build with `--pull` so the latest base layers are used:

```bash
docker build --pull -f mcp-server/Dockerfile -t cveworkbench-mcp .
```

## Docker Compose

Compose is the quickest way to run the full backend. It builds and runs all three services:

- `mcp-server` — port `127.0.0.1:8080`, with a named volume (`kev-data`) for the KEV cache.
- `crawl4ai-mcp` — port `127.0.0.1:8081`, `shm_size: 1g` for Chromium.
- `agent` — port `8000`, wired to talk to both MCP servers over the compose network, and started only after they come up.

Both MCP servers publish only to localhost; the agent's `8000` is published on all interfaces.

```bash
cp deploy/.env.example deploy/.env
# edit deploy/.env: set OPENROUTER_API_TOKEN (required) and, optionally,
# TAVILY_API_KEY, NVD_API_TOKEN, AGENT_BEARER_TOKEN, and any overrides

# build and start (from the repo root)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml build --pull
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up
```

The explicit `--env-file deploy/.env` is required: the compose file lives in `deploy/` but Compose looks for `.env` in the current directory, so without it the `OPENROUTER_API_TOKEN` interpolation fails (even for `build`). `--pull` refreshes the Chainguard base images. To run detached, add `-d`; to stop, `docker compose --env-file deploy/.env -f deploy/docker-compose.yml down` (add `-v` to also drop the KEV cache volume).

As with local development, the agent logs its bearer token at container startup unless you pinned `AGENT_BEARER_TOKEN` in `deploy/.env` (`docker compose ... logs agent` to see it) — either way, that token must be pasted into the Electron app's Settings before the app can reach it.

The system prompts in `agent/prompts/` are baked into the agent image at build time, so editing a prompt requires rebuilding: `docker compose --env-file deploy/.env -f deploy/docker-compose.yml build --pull agent` then `up -d agent`.

## Helm

A chart at `deploy/helm/cveworkbench` deploys the backend to Kubernetes (the Electron frontend is a local desktop client, not deployed). The chart currently deploys the `mcp-server` and `agent` services; the `crawl4ai-mcp` service is Compose-only for now, so under Helm the agent runs research mode without the `crawl_url` tool (it degrades gracefully, using MCP data and — if configured — Tavily).

**Prerequisites:** the two images (`cveworkbench-mcp`, `cveworkbench-agent`) must be reachable by the cluster — build and push them to a registry your nodes can pull from, then point the chart at it with `imageRegistry` (see below).

### Install

Provide secrets either inline or via a pre-created Secret. Inline:

```bash
helm install cveworkbench deploy/helm/cveworkbench \
  --set imageRegistry=<your-registry> \
  --set secrets.openrouterApiToken=<your-openrouter-key> \
  --set secrets.tavilyApiKey=<your-tavily-key>
```

Or reuse an existing Kubernetes Secret (must contain the key `OPENROUTER_API_TOKEN`; `TAVILY_API_KEY`, `NVD_API_TOKEN`, and `AGENT_BEARER_TOKEN` are optional):

```bash
helm install cveworkbench deploy/helm/cveworkbench \
  --set imageRegistry=<your-registry> \
  --set secrets.existingSecret=my-cveworkbench-secret
```

Upgrade with `helm upgrade cveworkbench deploy/helm/cveworkbench …` (same `--set` flags); remove with `helm uninstall cveworkbench`.

### Selecting the image registry

`imageRegistry` sets where images are pulled from without assuming a default registry. Left empty (the default), images render as `<repository>:<tag>` and resolve against the cluster's default registry; set it and each image becomes `<imageRegistry>/<repository>:<tag>` (a trailing slash is trimmed, and host:port forms like `registry.example.com:5000` are handled):

```bash
--set imageRegistry=ghcr.io/acme          # ghcr.io/acme/cveworkbench-agent:latest
--set imageRegistry=registry.example.com:5000
```

### Overridable values

See `deploy/helm/cveworkbench/values.yaml` for the full set. Common overrides:

| Value | Purpose |
| --- | --- |
| `imageRegistry` | Registry prefixed to every image (see above). |
| `mcpServer.image.*`, `agent.image.*` | Per-service `repository`, `tag`, `pullPolicy`. |
| `mcpServer.replicas`, `agent.replicas` | Replica counts. |
| `mcpServer.service.*`, `agent.service.*` | Service `type` and `port`. |
| `mcpServer.persistence.{enabled,size,storageClassName}` | Persist the KEV cache across restarts (a PVC; off by default). |
| `mcpServer.kevRefreshInterval` | KEV re-fetch interval. |
| `agent.llmProvider`, `agent.llmModel` | LLM backend and default model. |
| `agent.ingress.{enabled,className,host,path,pathType,tls,annotations}` | Optional Ingress for the agent. |
| `mcpServer.resources`, `agent.resources` | Pod resource requests/limits. |
| `logLevel` | Log verbosity for both services. |
| `secrets.*` | Inline token values, or `secrets.existingSecret` to use a pre-created Secret. |

Render the manifests without installing to check your values: `helm template cveworkbench deploy/helm/cveworkbench --set imageRegistry=<your-registry> …`.

## Tracing

The agent always logs a structured local trace of every run (LLM and tool calls
with timings; set `LOG_LEVEL=DEBUG` for full payloads). For full run
traceability — each LangGraph step, LLM call, tool call, token, latency and cost
in a browsable UI — it can also emit traces to a self-hosted
[Langfuse](https://langfuse.com/). Set `LANGFUSE_HOST`, `LANGFUSE_PUBLIC_KEY`,
and `LANGFUSE_SECRET_KEY` (e.g. in `deploy/.env`) and runs are traced under the
`cve-research` / `cve-triage` names, tagged by mode. Leave the keys empty and
the agent runs untraced — tracing never blocks a run, and an unreachable
Langfuse degrades quietly.

Langfuse itself is not bundled in this repo's Compose stack (its v3 self-hosted
deployment is a multi-service stack of its own); run it via
[Langfuse's self-hosting guide](https://langfuse.com/self-hosting) and point
`LANGFUSE_HOST` at it.

## PDF export

In research mode, once an analysis completes, the "Export PDF" button in the Electron app renders the result to a PDF file you choose on disk.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
