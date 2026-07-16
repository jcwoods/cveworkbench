# CVE Workbench — Design Specification

**Date:** 2026-07-15
**Status:** Approved

## Overview

CVE Workbench is an agentic CVE triage and research application. A Python backend
(two containers) uses LLMs to evaluate and research published vulnerabilities; an
Electron + React frontend presents the results. The frontend may run on a different
host than the backend containers, so the agent endpoint is user-configurable.

Two user-facing modes:

- **Research mode** — the user enters a single vulnerability identifier (CVE or GHSA).
  The agent performs a deep analysis driven by the system prompt in
  `prompts/cve-analyzer.md` and the result is rendered as formatted markdown.
- **Triage mode** — the user pastes a list of identifiers, one per line. The agent
  prioritizes them driven by `prompts/cve-triage.md` and returns structured JSON,
  displayed as a table. Clicking a row switches to research mode for that identifier.

## Repository Layout

```
cveworkbench/
├── prompts/                    # system prompts (baked into agent image, overridable via volume)
│   ├── cve-analyzer.md         # research mode system prompt (exists)
│   └── cve-triage.md           # triage mode system prompt (exists)
├── mcp-server/                 # Container 1 — Python (uv), FastMCP over SSE
│   ├── pyproject.toml
│   ├── Dockerfile
│   ├── src/vulnmcp/
│   └── tests/
├── agent/                      # Container 2 — Python (uv), LangGraph + FastAPI
│   ├── pyproject.toml
│   ├── Dockerfile
│   ├── src/cveagent/
│   └── tests/
├── frontend/                   # Electron + React + Vite
│   ├── package.json
│   ├── electron/               # main process + preload
│   └── src/                    # React renderer
└── deploy/
    ├── docker-compose.yml
    └── helm/cveworkbench/      # one chart, two Deployments + Services
```

All Python dependency and virtualenv management uses **uv** (`pyproject.toml` +
`uv.lock` per container; Dockerfiles use `uv sync --frozen`).

## Component 1: MCP Server (`mcp-server/`)

A FastMCP application exposed over the **SSE transport**, **unauthenticated**,
listening on port 8080. All outbound HTTP uses async `httpx`. Vulnerability data is
fetched and returned in JSON format.

### Tools

| Tool | Behavior |
|------|----------|
| `get_vulnerability(id)` | Routes `CVE-*` to NVD (OSV fallback), `GHSA-*` to the GitHub Advisory API (OSV fallback). Returns normalized JSON: id, description, severity/CVSS, CWE, CPEs/affected packages, references. |
| `search_by_date_range(source, start_date, end_date, date_type)` | `source` = nvd \| ghsa \| osv; `date_type` = published \| modified. Returns matching vulnerability summaries. |
| `get_epss(cve_ids)` | Batch query to `https://api.first.org/data/v1/epss`. Returns score + percentile per ID. |
| `get_kev(cve_id?)` | Served from the local KEV SQLite cache (indexed lookup by identifier). With an ID, returns that entry (or a not-listed marker); without, returns the full catalog summary. |

### KEV cache

- CISA KEV JSON is downloaded and loaded into a local **SQLite3 database** (path
  configurable via `KEV_DB_PATH`, default `/data/kev.sqlite` — a volume in both
  compose and Helm).
- Schema: a `kev_entries` table with one row per catalog entry (all CISA fields
  preserved, plus the raw entry JSON) and a **unique index on the vulnerability
  identifier (`cve_id`)** for fast lookups; a `kev_meta` table records catalog
  version, date released, and last refresh time.
- Each refresh replaces the table contents in a single transaction, so lookups never
  observe a partially loaded catalog.
- A background task refreshes the cache on a cadence set by `KEV_REFRESH_INTERVAL`
  (duration string: `2h`, `12h`, `24h`; default `12h`).
- Refresh on startup if the database is missing or stale; a stale database is still
  served if a refresh fails (with a logged warning and a `cache_age` field in
  responses).

### NVD API token

If the `NVD_API_TOKEN` environment variable is set, it is sent as the `apiKey`
header on **all** NVD requests. Requests retry with exponential backoff on 429/5xx,
respecting NVD's public vs keyed rate limits.

### Tracing

Every MCP tool invocation and every outbound HTTP request is logged with a duration.
At `LOG_LEVEL=DEBUG`, input arguments and response payloads are logged too.

## Component 2: Agentic Orchestrator (`agent/`)

FastAPI + LangGraph, listening on a configurable TCP host/port (default `0.0.0.0:8000`).

### HTTP API

| Route | Auth | Behavior |
|-------|------|----------|
| `POST /api/research` `{ "id": "CVE-..." }` | Bearer | Runs the research agent; response is an SSE stream. |
| `POST /api/triage` `{ "ids": ["CVE-...", "GHSA-..."] }` | Bearer | Runs the triage agent; response is an SSE stream. |
| `GET /healthz` | none | Liveness/readiness. |

SSE event types on both streams:

- `status` — coarse phase updates (e.g. "connecting to MCP", "analyzing").
- `tool_call` — tool name + arguments summary when a tool starts; matching event with
  duration and result summary when it finishes.
- `token` — incremental LLM text deltas (research mode).
- `result` — final payload: markdown string (research) or validated JSON rows (triage).
- `error` — terminal error with message.

### Authentication

- On startup, a bearer token is generated with `secrets.token_urlsafe(32)` and
  **printed to the log**. If `AGENT_BEARER_TOKEN` is set, that value is used instead
  (needed for Helm/multi-replica/restart stability) — and still logged as active.
- All `/api/*` routes require `Authorization: Bearer <token>`; `/healthz` does not.

### Agent construction

- LangGraph `create_react_agent` per request.
- MCP tools are attached via `langchain-mcp-adapters` (`MultiServerMCPClient`) using
  the **SSE** client pointed at the MCP server (`MCP_SERVER_URL` env, default
  `http://mcp-server:8080/sse`).
- **Research mode** additionally gets Tavily tools: `tavily_extract` (primary — used
  to resolve reference URLs found in vulnerability records) and `tavily_search` (for
  unknown or newly published resources). Tavily key from `TAVILY_API_KEY`.
- **Triage mode** gets only the MCP tools — the prompt's "no web search or fetch"
  rule is enforced by construction, not just instruction.
- System prompts are read from `prompts/cve-analyzer.md` and `prompts/cve-triage.md`
  (`PROMPTS_DIR` env, default `/app/prompts`).

### LLM provider scaffolding

```python
class LLMProvider(ABC):
    @abstractmethod
    def get_chat_model(self) -> BaseChatModel: ...

class OpenRouterProvider(LLMProvider):
    # ChatOpenAI with base_url="https://openrouter.ai/api/v1",
    # api_key from OPENROUTER_API_TOKEN, model from LLM_MODEL
```

- Provider selected by `LLM_PROVIDER` env (default `openrouter`); model by
  `LLM_MODEL`. A registry maps provider name → class so adding OpenAI/Anthropic later
  is one new subclass plus a registry entry, each reading its own credential env var.
- Missing credentials fail fast at startup with a clear log message.

### Triage output handling

The model is instructed (by the existing prompt) to return a JSON list. The agent
parses and validates it against a pydantic model
(`id, priority, vendor, product, versions, summary, desc`). Rows that fail
validation are emitted as `error`-flagged rows in the result, never silently dropped.
If the whole payload fails to parse, one repair attempt re-prompts the model with the
parse error before surfacing a terminal `error` event.

### Tracing

A LangChain callback handler logs every LLM call and tool call with timings
(start/stop, duration, token usage when available). At `LOG_LEVEL=DEBUG`, full
prompts, completions, tool inputs, and tool outputs are logged.

## Component 3: Frontend (`frontend/`)

Electron with `contextIsolation` enabled and a preload bridge; React 18 + Vite
renderer; TypeScript throughout.

### Settings

- Agent endpoint: host, port, TLS on/off; bearer token field.
- Persisted with `electron-store`; editable at any time from a settings screen.
- A "test connection" action hits `/healthz`.

### Research view

- Single input for a CVE/GHSA ID (validated against `CVE-\d{4}-\d{4,}` /
  `GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}`).
- Streams the analysis live: markdown rendered with `react-markdown` + GFM as tokens
  arrive; collapsible tool-activity timeline showing `tool_call` events with timings.
- **Export PDF** button: renderer sends the final analysis over IPC; the main process
  loads it in an offscreen BrowserWindow with print CSS and calls
  `webContents.printToPDF`, preserving all formatting; user picks the save path via a
  save dialog.

### Triage view

- Textarea, one identifier per line; blank lines and duplicates ignored; invalid
  lines flagged before submission.
- Results table: id, priority (color-coded P0/P1/P2/IGNORE), vendor, product,
  versions, summary. Rows populate when the `result` event arrives; `status` /
  `tool_call` events drive a progress indicator meanwhile.
- Clicking a row switches to the research view pre-filled with that identifier and
  starts the analysis.

### API client

A small typed client wraps `fetch` with the bearer header and parses the SSE stream
(`text/event-stream` over a POST body read via `ReadableStream`). Connection and auth
errors render as actionable messages (e.g. "check your token in Settings").

## Deployment

### docker-compose (`deploy/docker-compose.yml`)

- `mcp-server`: build from `mcp-server/`, port 8080, env `NVD_API_TOKEN`,
  `KEV_REFRESH_INTERVAL`, `LOG_LEVEL`; named volume for `/data` (KEV cache).
- `agent`: build from `agent/`, port 8000, `depends_on` mcp-server, env
  `OPENROUTER_API_TOKEN`, `TAVILY_API_KEY`, `LLM_PROVIDER`, `LLM_MODEL`,
  `MCP_SERVER_URL`, optional `AGENT_BEARER_TOKEN`, `LOG_LEVEL`.
- `.env`-file driven; secrets never baked into images.

### Helm (`deploy/helm/cveworkbench/`)

One chart containing:

- Two Deployments + two ClusterIP Services (`mcp-server`, `agent`).
- A Secret for `NVD_API_TOKEN`, `OPENROUTER_API_TOKEN`, `TAVILY_API_KEY`, and
  optional `AGENT_BEARER_TOKEN` (values may also reference an existing Secret).
- `values.yaml` knobs: image repo/tag, replicas, resources, `LOG_LEVEL`,
  `KEV_REFRESH_INTERVAL`, `LLM_PROVIDER`, `LLM_MODEL`, service types, and an
  optional Ingress for the agent.
- KEV cache: emptyDir by default, optional PVC.

## Error Handling

- Upstream API failures (NVD/GHSA/OSV/EPSS/KEV) surface as structured tool errors so
  the agent can adapt or report; retry-with-backoff on 429/5xx before failing.
- Agent stream always terminates with `result` or `error` — the UI never hangs.
- Frontend distinguishes: unreachable endpoint, 401 (bad token), stream aborted,
  agent-reported error.

## Testing

- **mcp-server**: `pytest` + `respx` mocks for NVD/GHSA/OSV/EPSS clients; KEV SQLite
  cache tests (load, indexed lookup, transactional refresh, staleness); tool-level
  tests via the FastMCP in-memory client.
- **agent**: unit tests with a fake `LLMProvider` returning canned tool-call/response
  sequences; triage JSON validation tests (valid, partial, malformed); auth
  middleware tests; SSE event ordering tests.
- **frontend**: `vitest` for the API client (SSE parsing, auth errors) and triage
  input parsing; component smoke tests for the two views.

## Decisions Log

| Decision | Choice | Why |
|----------|--------|-----|
| Frontend stack | React + Vite | User-selected; strong ecosystem for tables/markdown. |
| Agent core | LangGraph/LangChain | User-selected; `create_react_agent` + MCP adapters minimize glue code. |
| UI ↔ agent transport | POST + SSE stream | User chose live streaming; SSE-over-POST is simple and proxy-friendly. |
| PDF export | Electron `printToPDF` | User-selected; preserves on-screen formatting with no backend deps. |
| MCP transport | SSE | Required by user spec. |
| MCP auth | None | Required by user spec. |
| Python tooling | uv everywhere | Required by user spec. |
