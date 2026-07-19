# LangGraph agent traceability via Langfuse — Design

Date: 2026-07-19
Status: Implemented (autonomous session; backend choice confirmed with user = Langfuse self-hosted)

## Goal

Give the LangGraph ReAct agent full run traceability — every graph step, LLM
call, tool call, token, latency, and cost visible per run — by emitting traces
to a self-hosted Langfuse.

## Key constraint (drove the design)

The agent runs **langchain 1.x** (`langchain` 1.3.13, `langchain-core` 1.4.9).
- Langfuse **v2** SDK's LangChain handler imports `langchain.callbacks`, which
  no longer exists in 1.x → unusable.
- Langfuse **v4** SDK (`langfuse>=3` resolves to 4.14.0) ships
  `langfuse.langchain.CallbackHandler`, a real `langchain_core` callback that
  works with 1.x. It reads a process-global client configured from
  `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` / `LANGFUSE_HOST`.

The v4 SDK talks to a **Langfuse v3 server**, whose self-hosted footprint is
~6 services (Postgres, ClickHouse, Redis, MinIO, web, worker).

## Decisions

- **Agent-side integration, gated and optional.** A `get_langfuse_handler()`
  returns a `CallbackHandler` only when both Langfuse keys are set; otherwise
  `None`. Import is lazy and failure is swallowed with a warning — same
  graceful-degradation pattern as the crawler/Tavily tools. Tracing off by
  default; the agent runs unchanged when Langfuse isn't configured.
- **Flush per run.** The handler batches; after each run we flush the global
  client so traces land promptly and aren't lost between requests.
- **Keep the main app compose lean.** The main `docker-compose.yml` only gains
  `LANGFUSE_HOST` / `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` passthrough on
  the agent (empty → disabled). The Langfuse **server is not vendored** into
  this repo's stack — running its 6-service v3 deployment is a maintenance
  liability that drifts from upstream. Users point `LANGFUSE_HOST` at a Langfuse
  they run via Langfuse's official self-host compose (or Langfuse Cloud).
- **langfuse is a core agent dependency** (`langfuse>=3`) so the capability is
  present in the built image; it simply stays dormant until configured.

## Components

- `agent/pyproject.toml`: add `langfuse>=3`.
- `agent/src/cveagent/tracing.py`: `get_langfuse_handler()` + `flush_langfuse()`.
- `agent/src/cveagent/runner.py`: append the handler to the run's callbacks,
  tag the trace with the mode, and flush in a `finally`.
- `deploy/docker-compose.yml`: agent gets the three `LANGFUSE_*` env vars
  (defaulting empty).
- `deploy/.env.example`, `README.md`: document enabling it.

## Config

| Variable | Default | Purpose |
| --- | --- | --- |
| `LANGFUSE_HOST` | *(unset)* | Base URL of the self-hosted Langfuse server. |
| `LANGFUSE_PUBLIC_KEY` | *(unset)* | Project public key; enables tracing when set (with secret). |
| `LANGFUSE_SECRET_KEY` | *(unset)* | Project secret key. |

Tracing is enabled only when public + secret keys are both present.

## Testing

- Unit: handler is `None` when keys unset; a handler is returned when keys set.
- Full end-to-end (trace visible in the Langfuse UI) requires a running Langfuse
  server; documented, not asserted in CI.

## Out of scope / follow-ups

- Vendoring a turnkey self-hosted Langfuse stack (separate opt-in compose file).
- Helm wiring for the `LANGFUSE_*` env.
