# CVE Workbench

CVE Workbench is an agentic vulnerability triage and research application. It ships as a desktop app (Electron + React) backed by two services: an LLM-driven orchestrator that runs a LangGraph ReAct agent, and an MCP server that gives that agent normalized, cached access to public vulnerability data. The app supports two workflows: **research mode**, where you hand it a single CVE or GHSA identifier and get back a deep-dive analysis (description, severity, exploitation status, affected packages, and — with a Tavily key configured — links and context pulled from the live web); and **triage mode**, where you paste a list of identifiers and get back a single prioritized table (severity, EPSS score, KEV status, and a short rationale per entry) suitable for deciding what to patch first.

## Architecture

Three components talk to each other over HTTP/SSE. The Electron UI never talks to upstream vulnerability sources or the LLM directly — everything goes through the agent, which is the only component holding API credentials for OpenRouter and Tavily.

```
Electron UI  ──HTTP+SSE (bearer)──▶  agent :8000  ──MCP/SSE──▶  mcp-server :8080  ──▶  NVD / GHSA / OSV / EPSS / KEV
                                        │
                                        └──▶ OpenRouter (LLM) + Tavily (research mode)
```

- **`frontend/`** — Electron + React desktop app with a Chrome-style tab strip. The `+` button opens a launcher tab for single-CVE research or list-based triage; each analysis creates a new tab that persists across restarts. The gear button opens Settings (host/port/TLS/bearer token/model cost) as a singleton; the `×` closes individual tabs. Completed results are cached indefinitely; activating a tab older than 24 hours automatically re-runs it. Each research or triage tab includes an explicit Re-run button. Research output streams live over SSE and can be exported to PDF; triage output is a prioritized table where each priority badge shows its rationale as a tooltip and each row includes the reasoning for its prioritization. Settings includes a Model cost drop-down (High Cost (Claude Sonnet 4.5) / Medium Cost (Google Gemini 1.5 Pro) / Low Cost (DeepSeek-R1)) that is sent per request to override the agent's default LLM_MODEL.
- **`agent/`** — FastAPI service on port 8000. Exposes `POST /api/research` and `POST /api/triage`, both protected by a bearer token and both returning `EventSourceResponse` streams of `status` / `token` / `tool_call` / `result` / `error` events. Internally it builds a LangGraph ReAct agent (`langchain.agents.create_agent`) wired to the MCP server's tools via `langchain-mcp-adapters`, plus Tavily search/extract tools in research mode, and streams the run's intermediate steps and final answer back to the client.
- **`mcp-server/`** — FastMCP server on port 8080, exposed over SSE, with no auth of its own; it is unauthenticated by design and reachable by the agent over the internal Docker/Kubernetes network, and in the Compose deployment its published port is bound to localhost only (`127.0.0.1:8080`), not exposed on all host interfaces. It exposes four tools — `get_vulnerability`, `search_by_date_range`, `get_epss`, `get_kev` — backed by clients for NVD, GHSA, OSV, and EPSS, plus a locally cached, periodically refreshed copy of the CISA KEV catalog in SQLite.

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
| `MCP_SERVER_URL` | `http://mcp-server:8080/sse` | SSE URL of the mcp-server the agent connects to for tools. |
| `PROMPTS_DIR` | `/app/prompts` | Directory containing `cve-analyzer.md` and `cve-triage.md`, the system prompts for research and triage mode. |
| `LOG_LEVEL` | `INFO` | Log verbosity. |

## Local development

Each backend is a standalone `uv`-managed Python project with its own test suite; the frontend is a standard `npm` project.

```bash
# mcp-server
cd mcp-server && uv sync && uv run pytest

# agent
cd ../agent && uv sync && uv run pytest

# frontend
cd ../frontend && npm install && npm run dev
```

To run the two backends locally (outside Docker) so the Electron app has something to talk to:

```bash
# terminal 1 — mcp-server
cd mcp-server
KEV_DB_PATH=/tmp/kev.sqlite uv run python -m vulnmcp.server

# terminal 2 — agent
cd agent
PROMPTS_DIR=../prompts MCP_SERVER_URL=http://localhost:8080/sse \
  OPENROUTER_API_TOKEN=<your-key> uv run python -m cveagent.app
```

The agent logs its bearer token at startup (`agent bearer token (send as 'Authorization: Bearer <token>'): ...`); paste that value, along with host `localhost` and port `8000`, into the Electron app's Settings view and use "Test connection" to verify.

## Docker Compose

```bash
cp deploy/.env.example deploy/.env
# edit deploy/.env: set OPENROUTER_API_TOKEN (required) and, optionally,
# TAVILY_API_KEY, NVD_API_TOKEN, AGENT_BEARER_TOKEN, and any overrides
docker compose -f deploy/docker-compose.yml up --build
```

This builds and runs both `mcp-server` (port 8080, with a named volume for the KEV cache) and `agent` (port 8000, wired to talk to `mcp-server` over the compose network). As with local development, the agent logs its bearer token at container startup unless you pinned `AGENT_BEARER_TOKEN` in `deploy/.env` — either way, that token must be pasted into the Electron app's Settings before the app can reach it.

## Helm

A chart at `deploy/helm/cveworkbench` deploys both backend services to Kubernetes (the Electron frontend is a local desktop client, not deployed). Provide secrets either inline or via a pre-created Secret:

```bash
helm install cveworkbench deploy/helm/cveworkbench \
  --set secrets.openrouterApiToken=<your-openrouter-key> \
  --set secrets.tavilyApiKey=<your-tavily-key>
```

Or, to reuse an existing Kubernetes Secret (must contain the key `OPENROUTER_API_TOKEN`; `TAVILY_API_KEY`, `NVD_API_TOKEN`, and `AGENT_BEARER_TOKEN` are optional):

```bash
helm install cveworkbench deploy/helm/cveworkbench \
  --set secrets.existingSecret=my-cveworkbench-secret
```

See `deploy/helm/cveworkbench/values.yaml` for the full set of overridable values (replica counts, image repositories/tags, service types, KEV cache persistence, resource limits, log level). An optional Ingress for the agent can be enabled via `agent.ingress.enabled` (plus `agent.ingress.host` and friends).

## PDF export

In research mode, once an analysis completes, the "Export PDF" button in the Electron app renders the result to a PDF file you choose on disk.
