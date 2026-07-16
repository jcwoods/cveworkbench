# CVE Workbench Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an agentic CVE triage/research app: a Python MCP server (NVD/GHSA/OSV/EPSS/KEV data), a Python LangGraph orchestrator with a streaming HTTP API, an Electron+React frontend, and docker-compose + Helm deployment.

**Architecture:** The MCP server (FastMCP over SSE, unauthenticated, port 8080) fetches vulnerability data as JSON and caches the CISA KEV catalog in SQLite. The agent container (FastAPI + LangGraph, bearer-auth, port 8000) builds a ReAct agent per request with MCP tools (plus Tavily in research mode) and streams `status`/`token`/`tool_call`/`result`/`error` SSE events. The Electron frontend talks to a user-configurable agent endpoint and exports analyses to PDF via `printToPDF`.

**Tech Stack:** Python 3.12, uv, FastMCP (`mcp` SDK), httpx, respx, LangGraph, langchain-openai, langchain-mcp-adapters, langchain-tavily, FastAPI, sse-starlette, pydantic v2, Electron, electron-vite, React 18, TypeScript, vitest, docker compose, Helm.

**Spec:** `docs/superpowers/specs/2026-07-15-cveworkbench-design.md` — read it before starting any task.

## Global Constraints

- All Python dependency/venv management uses **uv** (`pyproject.toml` + `uv.lock`); run tests with `uv run pytest` from the component directory.
- Python `requires-python = ">=3.12"`.
- MCP server transport is **SSE**; MCP server is **unauthenticated**; listens on port **8080**.
- Agent listens on port **8000**; all `/api/*` routes require `Authorization: Bearer <token>`; `/healthz` is open.
- Exact env var names: `NVD_API_TOKEN`, `OPENROUTER_API_TOKEN`, `TAVILY_API_KEY`, `AGENT_BEARER_TOKEN`, `KEV_REFRESH_INTERVAL` (default `12h`), `KEV_DB_PATH` (default `/data/kev.sqlite`), `MCP_SERVER_URL` (default `http://mcp-server:8080/sse`), `LLM_PROVIDER` (default `openrouter`), `LLM_MODEL` (default `anthropic/claude-sonnet-4.5`), `LOG_LEVEL` (default `INFO`), `PROMPTS_DIR` (default `/app/prompts`), `MCP_HOST`/`MCP_PORT`, `AGENT_HOST`/`AGENT_PORT`.
- If `NVD_API_TOKEN` is set it must be sent as the `apiKey` header on **every** NVD request.
- All traced operations log durations at INFO; at DEBUG they also log input/output payloads.
- SSE event vocabulary (agent → frontend): `status`, `token`, `tool_call`, `result`, `error`. Every stream terminates with `result` or `error`.
- Triage priorities normalize to `P0 | P1 | P2 | IGNORE` (the prompt's example uses `IGNORED` — accept both, normalize to `IGNORE`).
- Frontend uses electron-vite conventions: `src/main/` (main process), `src/preload/`, `src/renderer/` (React) — this supersedes the spec's `electron/` + `src/` sketch.
- Commit after every task; commit messages in imperative mood (`feat: ...`, `test: ...`, `chore: ...`).

---

### Task 1: MCP server scaffold, tracing, and HTTP fetch utility

**Files:**
- Create: `mcp-server/pyproject.toml`
- Create: `mcp-server/src/vulnmcp/__init__.py` (empty)
- Create: `mcp-server/src/vulnmcp/tracing.py`
- Create: `mcp-server/src/vulnmcp/http.py`
- Create: `mcp-server/tests/__init__.py` (empty)
- Test: `mcp-server/tests/test_tracing.py`
- Test: `mcp-server/tests/test_http.py`

**Interfaces:**
- Produces: `tracing.setup_logging() -> None`; `tracing.traced(name: str)` decorator for async functions; `http.fetch_json(client, url, *, params=None, headers=None, retries=3, backoff=1.0) -> dict|list`; exceptions `http.UpstreamError`, `http.NotFoundError(UpstreamError)` (404 raises NotFoundError without retry).

- [ ] **Step 1: Create the project files**

`mcp-server/pyproject.toml`:

```toml
[project]
name = "vulnmcp"
version = "0.1.0"
description = "MCP server exposing NVD/GHSA/OSV/EPSS/KEV vulnerability data tools"
requires-python = ">=3.12"
dependencies = [
    "mcp>=1.9",
    "httpx>=0.27",
]

[dependency-groups]
dev = [
    "pytest>=8.3",
    "pytest-asyncio>=0.25",
    "respx>=0.22",
]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/vulnmcp"]

[tool.pytest.ini_options]
asyncio_mode = "auto"
testpaths = ["tests"]
```

Create empty `mcp-server/src/vulnmcp/__init__.py` and `mcp-server/tests/__init__.py`, then run:

```bash
cd mcp-server && uv sync
```

Expected: uv creates `.venv` and writes `uv.lock`.

- [ ] **Step 2: Write the failing tests**

`mcp-server/tests/test_tracing.py`:

```python
import logging

from vulnmcp.tracing import traced


async def test_traced_logs_duration(caplog):
    @traced("demo")
    async def add(a, b):
        return a + b

    with caplog.at_level(logging.INFO):
        assert await add(1, 2) == 3
    assert any("duration_ms" in r.getMessage() for r in caplog.records)


async def test_traced_logs_payloads_at_debug(caplog):
    @traced("demo")
    async def add(a, b):
        return a + b

    with caplog.at_level(logging.DEBUG):
        await add(1, 2)
    assert any("output=3" in r.getMessage() for r in caplog.records)
    assert any("input" in r.getMessage() for r in caplog.records)


async def test_traced_logs_failures(caplog):
    @traced("demo")
    async def boom():
        raise ValueError("nope")

    with caplog.at_level(logging.INFO):
        try:
            await boom()
        except ValueError:
            pass
    assert any("failed" in r.getMessage() for r in caplog.records)
```

`mcp-server/tests/test_http.py`:

```python
import httpx
import pytest
import respx

from vulnmcp.http import NotFoundError, UpstreamError, fetch_json


@respx.mock
async def test_retries_on_429_then_succeeds():
    route = respx.get("https://api.test/x")
    route.side_effect = [httpx.Response(429), httpx.Response(200, json={"ok": True})]
    async with httpx.AsyncClient() as client:
        assert await fetch_json(client, "https://api.test/x", backoff=0) == {"ok": True}
    assert route.call_count == 2


@respx.mock
async def test_404_raises_not_found_without_retry():
    route = respx.get("https://api.test/x").mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        with pytest.raises(NotFoundError):
            await fetch_json(client, "https://api.test/x", backoff=0)
    assert route.call_count == 1


@respx.mock
async def test_persistent_500_raises_upstream_error():
    respx.get("https://api.test/x").mock(return_value=httpx.Response(500))
    async with httpx.AsyncClient() as client:
        with pytest.raises(UpstreamError):
            await fetch_json(client, "https://api.test/x", retries=1, backoff=0)
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd mcp-server && uv run pytest -v`
Expected: FAIL — `ModuleNotFoundError` / import errors for `vulnmcp.tracing` and `vulnmcp.http`.

- [ ] **Step 4: Implement tracing and http modules**

`mcp-server/src/vulnmcp/tracing.py`:

```python
"""Structured call tracing: every traced call logs a duration; DEBUG adds payloads."""
import functools
import logging
import os
import time


def setup_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def traced(name: str):
    """Decorate an async callable: log start/duration at INFO, I/O payloads at DEBUG."""
    log = logging.getLogger(f"trace.{name}")

    def decorator(fn):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            if log.isEnabledFor(logging.DEBUG):
                log.debug("input args=%r kwargs=%r", args, kwargs)
            start = time.perf_counter()
            try:
                result = await fn(*args, **kwargs)
            except Exception as exc:
                log.info(
                    "failed duration_ms=%.1f error=%r",
                    (time.perf_counter() - start) * 1000,
                    exc,
                )
                raise
            log.info("ok duration_ms=%.1f", (time.perf_counter() - start) * 1000)
            if log.isEnabledFor(logging.DEBUG):
                log.debug("output=%r", result)
            return result

        return wrapper

    return decorator
```

`mcp-server/src/vulnmcp/http.py`:

```python
"""Traced HTTP JSON fetching with retry/backoff for upstream vulnerability APIs."""
import asyncio
import logging
import time

import httpx

log = logging.getLogger("vulnmcp.http")

RETRY_STATUSES = {429, 500, 502, 503, 504}


class UpstreamError(Exception):
    """An upstream API call failed after retries."""


class NotFoundError(UpstreamError):
    """The upstream API returned 404 for the requested resource."""


async def fetch_json(client, url, *, params=None, headers=None, retries=3, backoff=1.0):
    last_status = None
    for attempt in range(retries + 1):
        start = time.perf_counter()
        try:
            resp = await client.get(url, params=params, headers=headers)
        except httpx.TransportError as exc:
            log.warning("GET %s transport error attempt=%d: %r", url, attempt, exc)
            if attempt == retries:
                raise UpstreamError(f"GET {url}: {exc}") from exc
            await asyncio.sleep(backoff * 2**attempt)
            continue
        duration_ms = (time.perf_counter() - start) * 1000
        log.info("GET %s status=%d duration_ms=%.1f", url, resp.status_code, duration_ms)
        last_status = resp.status_code
        if resp.status_code == 404:
            raise NotFoundError(f"GET {url}: 404")
        if resp.status_code in RETRY_STATUSES and attempt < retries:
            await asyncio.sleep(backoff * 2**attempt)
            continue
        if resp.status_code >= 400:
            raise UpstreamError(f"GET {url}: {resp.status_code}")
        if log.isEnabledFor(logging.DEBUG):
            log.debug("GET %s response=%s", url, resp.text[:2000])
        return resp.json()
    raise UpstreamError(f"GET {url}: {last_status} after {retries + 1} attempts")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd mcp-server && uv run pytest -v`
Expected: 6 tests PASS.

- [ ] **Step 6: Commit**

```bash
git add mcp-server
git commit -m "feat: scaffold MCP server with tracing and retrying HTTP fetch"
```

---

### Task 2: NVD client

**Files:**
- Create: `mcp-server/src/vulnmcp/clients/__init__.py` (empty)
- Create: `mcp-server/src/vulnmcp/clients/nvd.py`
- Test: `mcp-server/tests/test_nvd.py`

**Interfaces:**
- Consumes: `http.fetch_json`, `http.NotFoundError` (Task 1).
- Produces: `nvd.get_cve(client, cve_id: str) -> dict | None` (None when NVD has no record); `nvd.search(client, start_date: str, end_date: str, date_type: str = "published") -> list[dict]` (dates `YYYY-MM-DD`; `date_type` in `published|modified`); `nvd.normalize(cve: dict) -> dict` returning keys `id, source, published, modified, description, cvss, cwes, cpes, references`.

- [ ] **Step 1: Write the failing tests**

`mcp-server/tests/test_nvd.py`:

```python
import httpx
import respx

from vulnmcp.clients.nvd import NVD_API, get_cve, search

NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-3094",
                "published": "2024-03-29T17:15:21.000",
                "lastModified": "2024-06-04T17:15:21.000",
                "descriptions": [{"lang": "en", "value": "Malicious code in xz."}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            }
                        }
                    ]
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-506"}]}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*"}
                                ]
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://example.com/advisory"}],
            }
        }
    ]
}


@respx.mock
async def test_get_cve_normalizes(monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    respx.get(NVD_API).mock(return_value=httpx.Response(200, json=NVD_RESPONSE))
    async with httpx.AsyncClient() as client:
        vuln = await get_cve(client, "CVE-2024-3094")
    assert vuln["id"] == "CVE-2024-3094"
    assert vuln["source"] == "nvd"
    assert vuln["cvss"]["score"] == 10.0
    assert vuln["cvss"]["severity"] == "CRITICAL"
    assert vuln["cwes"] == ["CWE-506"]
    assert vuln["cpes"] == ["cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*"]
    assert vuln["references"] == ["https://example.com/advisory"]


@respx.mock
async def test_get_cve_returns_none_when_absent(monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    respx.get(NVD_API).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    async with httpx.AsyncClient() as client:
        assert await get_cve(client, "CVE-1999-0001") is None


@respx.mock
async def test_nvd_api_token_sent_as_header(monkeypatch):
    monkeypatch.setenv("NVD_API_TOKEN", "sekret")
    route = respx.get(NVD_API).mock(
        return_value=httpx.Response(200, json={"vulnerabilities": []})
    )
    async with httpx.AsyncClient() as client:
        await get_cve(client, "CVE-1999-0001")
    assert route.calls.last.request.headers["apiKey"] == "sekret"


@respx.mock
async def test_search_uses_modified_date_params(monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    route = respx.get(NVD_API).mock(
        return_value=httpx.Response(200, json={"vulnerabilities": []})
    )
    async with httpx.AsyncClient() as client:
        assert await search(client, "2024-01-01", "2024-01-31", "modified") == []
    params = route.calls.last.request.url.params
    assert params["lastModStartDate"].startswith("2024-01-01")
    assert params["lastModEndDate"].startswith("2024-01-31")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd mcp-server && uv run pytest tests/test_nvd.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'vulnmcp.clients'`.

- [ ] **Step 3: Implement the NVD client**

Create empty `mcp-server/src/vulnmcp/clients/__init__.py`. Then `mcp-server/src/vulnmcp/clients/nvd.py`:

```python
"""NIST NVD 2.0 API client. Sends the apiKey header when NVD_API_TOKEN is set."""
import os

from ..http import fetch_json

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _headers() -> dict:
    token = os.environ.get("NVD_API_TOKEN")
    return {"apiKey": token} if token else {}


def normalize(cve: dict) -> dict:
    metrics = cve.get("metrics", {})
    cvss = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            entry = metrics[key][0]
            data = entry["cvssData"]
            cvss = {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "vector": data.get("vectorString"),
                "severity": data.get("baseSeverity") or entry.get("baseSeverity"),
            }
            break
    description = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    cpes = [
        match["criteria"]
        for config in cve.get("configurations", [])
        for node in config.get("nodes", [])
        for match in node.get("cpeMatch", [])
    ]
    cwes = [
        d["value"]
        for weakness in cve.get("weaknesses", [])
        for d in weakness.get("description", [])
        if d.get("lang") == "en"
    ]
    return {
        "id": cve["id"],
        "source": "nvd",
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "description": description,
        "cvss": cvss,
        "cwes": cwes,
        "cpes": cpes,
        "references": [r["url"] for r in cve.get("references", [])],
    }


async def get_cve(client, cve_id: str) -> dict | None:
    data = await fetch_json(client, NVD_API, params={"cveId": cve_id}, headers=_headers())
    vulns = data.get("vulnerabilities", [])
    return normalize(vulns[0]["cve"]) if vulns else None


async def search(client, start_date: str, end_date: str, date_type: str = "published") -> list[dict]:
    prefix = "pub" if date_type == "published" else "lastMod"
    params = {
        f"{prefix}StartDate": f"{start_date}T00:00:00.000",
        f"{prefix}EndDate": f"{end_date}T23:59:59.999",
    }
    data = await fetch_json(client, NVD_API, params=params, headers=_headers())
    return [normalize(v["cve"]) for v in data.get("vulnerabilities", [])]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd mcp-server && uv run pytest tests/test_nvd.py -v`
Expected: 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add mcp-server
git commit -m "feat: NVD client with apiKey header and normalization"
```

---

### Task 3: GHSA and OSV clients

**Files:**
- Create: `mcp-server/src/vulnmcp/clients/ghsa.py`
- Create: `mcp-server/src/vulnmcp/clients/osv.py`
- Test: `mcp-server/tests/test_ghsa.py`
- Test: `mcp-server/tests/test_osv.py`

**Interfaces:**
- Consumes: `http.fetch_json`, `http.NotFoundError` (Task 1).
- Produces: `ghsa.get_advisory(client, ghsa_id: str) -> dict` (raises `NotFoundError` on 404); `ghsa.search(client, start_date, end_date, date_type="published") -> list[dict]`; `osv.get_vuln(client, vuln_id: str) -> dict` (raises `NotFoundError` on 404). Normalized dicts share the shape from Task 2 where fields exist; GHSA adds `affected` (list of `{ecosystem, package, vulnerable_version_range, first_patched_version}`), OSV adds `aliases` and `affected`.

- [ ] **Step 1: Write the failing tests**

`mcp-server/tests/test_ghsa.py`:

```python
import httpx
import respx

from vulnmcp.clients.ghsa import GHSA_API, get_advisory, search

GHSA_RESPONSE = {
    "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
    "cve_id": "CVE-2021-44228",
    "summary": "Log4Shell",
    "description": "JNDI features do not protect against attacker controlled LDAP.",
    "severity": "critical",
    "published_at": "2021-12-10T00:40:56Z",
    "updated_at": "2025-01-01T00:00:00Z",
    "cvss": {"score": 10.0, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
    "cwes": [{"cwe_id": "CWE-400"}, {"cwe_id": "CWE-502"}],
    "vulnerabilities": [
        {
            "package": {"ecosystem": "maven", "name": "org.apache.logging.log4j:log4j-core"},
            "vulnerable_version_range": ">= 2.0-beta9, < 2.3.1",
            "first_patched_version": "2.3.1",
        }
    ],
    "references": ["https://logging.apache.org/log4j/2.x/security.html"],
}


@respx.mock
async def test_get_advisory_normalizes():
    respx.get(f"{GHSA_API}/GHSA-jfh8-c2jp-5v3q").mock(
        return_value=httpx.Response(200, json=GHSA_RESPONSE)
    )
    async with httpx.AsyncClient() as client:
        adv = await get_advisory(client, "GHSA-jfh8-c2jp-5v3q")
    assert adv["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert adv["source"] == "ghsa"
    assert adv["aliases"] == ["CVE-2021-44228"]
    assert adv["cvss"]["score"] == 10.0
    assert adv["cwes"] == ["CWE-400", "CWE-502"]
    assert adv["affected"][0]["package"] == "org.apache.logging.log4j:log4j-core"


@respx.mock
async def test_search_uses_published_range():
    route = respx.get(GHSA_API).mock(return_value=httpx.Response(200, json=[]))
    async with httpx.AsyncClient() as client:
        assert await search(client, "2024-01-01", "2024-01-31") == []
    assert route.calls.last.request.url.params["published"] == "2024-01-01..2024-01-31"


@respx.mock
async def test_search_uses_updated_range_for_modified():
    route = respx.get(GHSA_API).mock(return_value=httpx.Response(200, json=[]))
    async with httpx.AsyncClient() as client:
        await search(client, "2024-01-01", "2024-01-31", "modified")
    assert route.calls.last.request.url.params["updated"] == "2024-01-01..2024-01-31"
```

`mcp-server/tests/test_osv.py`:

```python
import httpx
import pytest
import respx

from vulnmcp.clients.osv import OSV_API, get_vuln
from vulnmcp.http import NotFoundError

OSV_RESPONSE = {
    "id": "GHSA-jfh8-c2jp-5v3q",
    "aliases": ["CVE-2021-44228"],
    "published": "2021-12-10T00:40:56Z",
    "modified": "2025-01-01T00:00:00Z",
    "summary": "Log4Shell",
    "details": "Remote code execution in log4j-core.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}],
        }
    ],
    "references": [{"type": "WEB", "url": "https://logging.apache.org/log4j/2.x/security.html"}],
}


@respx.mock
async def test_get_vuln_normalizes():
    respx.get(f"{OSV_API}/vulns/GHSA-jfh8-c2jp-5v3q").mock(
        return_value=httpx.Response(200, json=OSV_RESPONSE)
    )
    async with httpx.AsyncClient() as client:
        vuln = await get_vuln(client, "GHSA-jfh8-c2jp-5v3q")
    assert vuln["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert vuln["source"] == "osv"
    assert vuln["aliases"] == ["CVE-2021-44228"]
    assert vuln["description"] == "Remote code execution in log4j-core."
    assert vuln["references"] == ["https://logging.apache.org/log4j/2.x/security.html"]


@respx.mock
async def test_get_vuln_404_raises_not_found():
    respx.get(f"{OSV_API}/vulns/CVE-0000-0000").mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        with pytest.raises(NotFoundError):
            await get_vuln(client, "CVE-0000-0000")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd mcp-server && uv run pytest tests/test_ghsa.py tests/test_osv.py -v`
Expected: FAIL — import errors.

- [ ] **Step 3: Implement the clients**

`mcp-server/src/vulnmcp/clients/ghsa.py`:

```python
"""GitHub Security Advisory (global advisories) REST API client."""
from ..http import fetch_json

GHSA_API = "https://api.github.com/advisories"
_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def normalize(adv: dict) -> dict:
    cvss = adv.get("cvss") or {}
    return {
        "id": adv["ghsa_id"],
        "source": "ghsa",
        "aliases": [adv["cve_id"]] if adv.get("cve_id") else [],
        "published": adv.get("published_at"),
        "modified": adv.get("updated_at"),
        "description": adv.get("description") or adv.get("summary", ""),
        "severity": adv.get("severity"),
        "cvss": (
            {"score": cvss.get("score"), "vector": cvss.get("vector_string")}
            if cvss.get("score") is not None
            else None
        ),
        "cwes": [c["cwe_id"] for c in adv.get("cwes", [])],
        "affected": [
            {
                "ecosystem": v.get("package", {}).get("ecosystem"),
                "package": v.get("package", {}).get("name"),
                "vulnerable_version_range": v.get("vulnerable_version_range"),
                "first_patched_version": v.get("first_patched_version"),
            }
            for v in adv.get("vulnerabilities", [])
        ],
        "references": adv.get("references", []),
    }


async def get_advisory(client, ghsa_id: str) -> dict:
    return normalize(await fetch_json(client, f"{GHSA_API}/{ghsa_id}", headers=_HEADERS))


async def search(client, start_date: str, end_date: str, date_type: str = "published") -> list[dict]:
    param = "published" if date_type == "published" else "updated"
    data = await fetch_json(
        client,
        GHSA_API,
        params={param: f"{start_date}..{end_date}", "per_page": 100},
        headers=_HEADERS,
    )
    return [normalize(adv) for adv in data]
```

`mcp-server/src/vulnmcp/clients/osv.py`:

```python
"""OSV.dev API client (fallback source for both CVE and GHSA identifiers)."""
from ..http import fetch_json

OSV_API = "https://api.osv.dev/v1"


def normalize(vuln: dict) -> dict:
    return {
        "id": vuln["id"],
        "source": "osv",
        "aliases": vuln.get("aliases", []),
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "description": vuln.get("details") or vuln.get("summary", ""),
        "severity": vuln.get("severity", []),
        "affected": vuln.get("affected", []),
        "references": [r["url"] for r in vuln.get("references", [])],
    }


async def get_vuln(client, vuln_id: str) -> dict:
    return normalize(await fetch_json(client, f"{OSV_API}/vulns/{vuln_id}"))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd mcp-server && uv run pytest tests/test_ghsa.py tests/test_osv.py -v`
Expected: 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add mcp-server
git commit -m "feat: GHSA and OSV clients"
```

---

### Task 4: EPSS client and KEV SQLite cache

**Files:**
- Create: `mcp-server/src/vulnmcp/clients/epss.py`
- Create: `mcp-server/src/vulnmcp/kev.py`
- Test: `mcp-server/tests/test_epss.py`
- Test: `mcp-server/tests/test_kev.py`

**Interfaces:**
- Consumes: `http.fetch_json` (Task 1).
- Produces: `epss.get_scores(client, cve_ids: list[str]) -> list[dict]` (each `{id, epss, percentile, date}`); `kev.KevCache(db_path)` with methods `load_catalog(catalog: dict) -> int`, `async refresh(client) -> int`, `lookup(cve_id: str) -> dict` (`{cve_id, listed, entry?, cache_age_seconds}`), `summary() -> dict` (`{entry_count, catalog_version, date_released, cache_age_seconds}`), `age_seconds() -> float | None`; `kev.parse_interval(text: str) -> int` (seconds); constant `kev.KEV_URL`.

- [ ] **Step 1: Write the failing tests**

`mcp-server/tests/test_epss.py`:

```python
import httpx
import respx

from vulnmcp.clients.epss import EPSS_API, get_scores

EPSS_RESPONSE = {
    "data": [
        {"cve": "CVE-2021-44228", "epss": "0.975450000", "percentile": "0.999990000", "date": "2026-07-14"},
        {"cve": "CVE-2024-3094", "epss": "0.123000000", "percentile": "0.950000000", "date": "2026-07-14"},
    ]
}


@respx.mock
async def test_get_scores_batches_ids():
    route = respx.get(EPSS_API).mock(return_value=httpx.Response(200, json=EPSS_RESPONSE))
    async with httpx.AsyncClient() as client:
        scores = await get_scores(client, ["CVE-2021-44228", "CVE-2024-3094"])
    assert route.calls.last.request.url.params["cve"] == "CVE-2021-44228,CVE-2024-3094"
    assert scores[0] == {
        "id": "CVE-2021-44228",
        "epss": 0.97545,
        "percentile": 0.99999,
        "date": "2026-07-14",
    }
```

`mcp-server/tests/test_kev.py`:

```python
import httpx
import pytest
import respx

from vulnmcp.kev import KEV_URL, KevCache, parse_interval

CATALOG = {
    "catalogVersion": "2026.07.14",
    "dateReleased": "2026-07-14T12:00:00Z",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "shortDescription": "Log4Shell RCE",
            "knownRansomwareCampaignUse": "Known",
        },
        {"cveID": "CVE-2024-3094", "vendorProject": "Tukaani", "product": "XZ Utils"},
    ],
}


def test_load_and_indexed_lookup(tmp_path):
    cache = KevCache(tmp_path / "kev.sqlite")
    assert cache.load_catalog(CATALOG) == 2
    hit = cache.lookup("CVE-2021-44228")
    assert hit["listed"] is True
    assert hit["entry"]["product"] == "Log4j2"
    assert hit["cache_age_seconds"] >= 0
    miss = cache.lookup("CVE-1999-0001")
    assert miss["listed"] is False


def test_reload_replaces_catalog(tmp_path):
    cache = KevCache(tmp_path / "kev.sqlite")
    cache.load_catalog(CATALOG)
    cache.load_catalog({"catalogVersion": "2026.07.15", "vulnerabilities": []})
    assert cache.summary()["entry_count"] == 0
    assert cache.summary()["catalog_version"] == "2026.07.15"
    assert cache.lookup("CVE-2021-44228")["listed"] is False


def test_unique_index_exists(tmp_path):
    cache = KevCache(tmp_path / "kev.sqlite")
    with cache._connect() as con:
        indexes = {r["name"] for r in con.execute("PRAGMA index_list('kev_entries')")}
    assert "idx_kev_entries_cve_id" in indexes


def test_age_none_before_first_load(tmp_path):
    assert KevCache(tmp_path / "kev.sqlite").age_seconds() is None


@respx.mock
async def test_refresh_downloads_catalog(tmp_path):
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=CATALOG))
    cache = KevCache(tmp_path / "kev.sqlite")
    async with httpx.AsyncClient() as client:
        assert await cache.refresh(client) == 2


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("2h", 7200), ("12h", 43200), ("24h", 86400), ("30m", 1800), ("90", 90), ("1d", 86400)],
)
def test_parse_interval(text, seconds):
    assert parse_interval(text) == seconds


def test_parse_interval_rejects_garbage():
    with pytest.raises(ValueError):
        parse_interval("soon")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd mcp-server && uv run pytest tests/test_epss.py tests/test_kev.py -v`
Expected: FAIL — import errors.

- [ ] **Step 3: Implement EPSS client and KEV cache**

`mcp-server/src/vulnmcp/clients/epss.py`:

```python
"""FIRST.org EPSS API client."""
from ..http import fetch_json

EPSS_API = "https://api.first.org/data/v1/epss"


async def get_scores(client, cve_ids: list[str]) -> list[dict]:
    data = await fetch_json(client, EPSS_API, params={"cve": ",".join(cve_ids)})
    return [
        {
            "id": row["cve"],
            "epss": float(row["epss"]),
            "percentile": float(row["percentile"]),
            "date": row.get("date"),
        }
        for row in data.get("data", [])
    ]
```

`mcp-server/src/vulnmcp/kev.py`:

```python
"""Local CISA KEV catalog cache backed by SQLite (indexed lookups by CVE id)."""
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .http import fetch_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_interval(text: str) -> int:
    """'2h' -> 7200. Supports s/m/h/d suffixes; a bare number is seconds."""
    m = re.fullmatch(r"(\d+)([smhd]?)", text.strip().lower())
    if not m:
        raise ValueError(f"invalid interval: {text!r}")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


class KevCache:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as con, con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS kev_entries"
                " (cve_id TEXT NOT NULL, entry_json TEXT NOT NULL)"
            )
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_kev_entries_cve_id"
                " ON kev_entries (cve_id)"
            )
            con.execute(
                "CREATE TABLE IF NOT EXISTS kev_meta"
                " (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        return con

    def load_catalog(self, catalog: dict) -> int:
        entries = catalog.get("vulnerabilities", [])
        # One transaction: lookups never observe a partially loaded catalog.
        with closing(self._connect()) as con, con:
            con.execute("DELETE FROM kev_entries")
            con.executemany(
                "INSERT INTO kev_entries (cve_id, entry_json) VALUES (?, ?)",
                [(e["cveID"], json.dumps(e)) for e in entries],
            )
            con.executemany(
                "INSERT INTO kev_meta (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [
                    ("catalog_version", str(catalog.get("catalogVersion", ""))),
                    ("date_released", str(catalog.get("dateReleased", ""))),
                    ("refreshed_at", str(time.time())),
                ],
            )
        return len(entries)

    async def refresh(self, client) -> int:
        return self.load_catalog(await fetch_json(client, KEV_URL))

    def _meta(self) -> dict:
        with closing(self._connect()) as con:
            return {r["key"]: r["value"] for r in con.execute("SELECT key, value FROM kev_meta")}

    def age_seconds(self) -> float | None:
        refreshed = self._meta().get("refreshed_at")
        return time.time() - float(refreshed) if refreshed else None

    def lookup(self, cve_id: str) -> dict:
        with closing(self._connect()) as con:
            row = con.execute(
                "SELECT entry_json FROM kev_entries WHERE cve_id = ?", (cve_id.upper(),)
            ).fetchone()
        base = {"cve_id": cve_id.upper(), "cache_age_seconds": self.age_seconds()}
        if row is None:
            return {**base, "listed": False}
        return {**base, "listed": True, "entry": json.loads(row["entry_json"])}

    def summary(self) -> dict:
        with closing(self._connect()) as con:
            count = con.execute("SELECT COUNT(*) AS n FROM kev_entries").fetchone()["n"]
        meta = self._meta()
        return {
            "entry_count": count,
            "catalog_version": meta.get("catalog_version"),
            "date_released": meta.get("date_released"),
            "cache_age_seconds": self.age_seconds(),
        }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd mcp-server && uv run pytest tests/test_epss.py tests/test_kev.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add mcp-server
git commit -m "feat: EPSS client and SQLite-backed KEV cache"
```

---

### Task 5: FastMCP server wiring with KEV refresh loop

**Files:**
- Create: `mcp-server/src/vulnmcp/server.py`
- Test: `mcp-server/tests/test_server.py`

**Interfaces:**
- Consumes: everything from Tasks 1–4.
- Produces: module `vulnmcp.server` with FastMCP instance `mcp` exposing tools `get_vulnerability(vuln_id)`, `search_by_date_range(source, start_date, end_date, date_type="published")`, `get_epss(cve_ids)`, `get_kev(cve_id=None)`; `configure(http_client, kev_cache)` for tests/lifespan; `main()` entrypoint running SSE on `MCP_HOST:MCP_PORT` (default `0.0.0.0:8080`). Runnable as `python -m vulnmcp.server`.

- [ ] **Step 1: Write the failing tests**

`mcp-server/tests/test_server.py`:

```python
import httpx
import respx

from vulnmcp import server
from vulnmcp.clients.nvd import NVD_API
from vulnmcp.clients.osv import OSV_API
from vulnmcp.kev import KevCache


async def test_all_tools_registered():
    names = {t.name for t in await server.mcp.list_tools()}
    assert names == {"get_vulnerability", "search_by_date_range", "get_epss", "get_kev"}


@respx.mock
async def test_get_vulnerability_falls_back_to_osv(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    respx.get(NVD_API).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    respx.get(f"{OSV_API}/vulns/CVE-2020-8203").mock(
        return_value=httpx.Response(200, json={"id": "CVE-2020-8203", "details": "proto pollution"})
    )
    async with httpx.AsyncClient() as client:
        server.configure(client, KevCache(tmp_path / "kev.sqlite"))
        result = await server._get_vulnerability("cve-2020-8203")
    assert result["source"] == "osv"
    assert result["id"] == "CVE-2020-8203"


async def test_get_vulnerability_rejects_unknown_format(tmp_path):
    async with httpx.AsyncClient() as client:
        server.configure(client, KevCache(tmp_path / "kev.sqlite"))
        result = await server._get_vulnerability("BOGUS-123")
    assert "error" in result


async def test_search_rejects_osv_source(tmp_path):
    async with httpx.AsyncClient() as client:
        server.configure(client, KevCache(tmp_path / "kev.sqlite"))
        result = await server._search_by_date_range("osv", "2024-01-01", "2024-01-31", "published")
    assert "error" in result


async def test_get_kev_lookup_and_summary(tmp_path):
    kev = KevCache(tmp_path / "kev.sqlite")
    kev.load_catalog(
        {"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2021-44228", "product": "Log4j2"}]}
    )
    async with httpx.AsyncClient() as client:
        server.configure(client, kev)
        hit = await server._get_kev("CVE-2021-44228")
        summary = await server._get_kev(None)
    assert hit["listed"] is True
    assert summary["entry_count"] == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd mcp-server && uv run pytest tests/test_server.py -v`
Expected: FAIL — `vulnmcp.server` does not exist.

- [ ] **Step 3: Implement the server**

`mcp-server/src/vulnmcp/server.py`:

```python
"""FastMCP server exposing vulnerability data tools over SSE (unauthenticated)."""
import asyncio
import logging
import os
from contextlib import asynccontextmanager

import httpx
from mcp.server.fastmcp import FastMCP

from .clients import epss, ghsa, nvd, osv
from .http import NotFoundError, UpstreamError
from .kev import KevCache, parse_interval
from .tracing import setup_logging, traced

log = logging.getLogger("vulnmcp.server")

_http: httpx.AsyncClient | None = None
_kev: KevCache | None = None


def configure(http_client: httpx.AsyncClient, kev_cache: KevCache) -> None:
    global _http, _kev
    _http = http_client
    _kev = kev_cache


async def _kev_refresh_loop(interval: int) -> None:
    while True:
        age = _kev.age_seconds()
        if age is None or age >= interval:
            try:
                count = await _kev.refresh(_http)
                log.info("KEV catalog refreshed: %d entries", count)
            except UpstreamError:
                log.warning("KEV refresh failed; serving existing cache", exc_info=True)
        await asyncio.sleep(min(interval, 60))


@asynccontextmanager
async def _lifespan(server):
    configure(
        httpx.AsyncClient(timeout=30),
        KevCache(os.environ.get("KEV_DB_PATH", "/data/kev.sqlite")),
    )
    interval = parse_interval(os.environ.get("KEV_REFRESH_INTERVAL", "12h"))
    task = asyncio.create_task(_kev_refresh_loop(interval))
    try:
        yield {}
    finally:
        task.cancel()
        await _http.aclose()


mcp = FastMCP("vuln-data", lifespan=_lifespan)


async def _lookup(fn, vuln_id: str) -> dict | None:
    try:
        return await fn(_http, vuln_id)
    except NotFoundError:
        return None
    except UpstreamError as exc:
        log.warning("lookup via %s failed: %s", fn.__module__, exc)
        return None


@traced("tool.get_vulnerability")
async def _get_vulnerability(vuln_id: str) -> dict:
    vid = vuln_id.strip()
    if vid.upper().startswith("CVE-"):
        vid = vid.upper()
        result = await _lookup(nvd.get_cve, vid) or await _lookup(osv.get_vuln, vid)
    elif vid.upper().startswith("GHSA-"):
        vid = "GHSA-" + vid[5:].lower()
        result = await _lookup(ghsa.get_advisory, vid) or await _lookup(osv.get_vuln, vid)
    else:
        return {"error": f"unrecognized identifier format: {vuln_id!r} (expected CVE-* or GHSA-*)"}
    return result or {"error": f"{vid} not found in NVD, GHSA, or OSV"}


@traced("tool.search_by_date_range")
async def _search_by_date_range(source: str, start_date: str, end_date: str, date_type: str) -> list | dict:
    if date_type not in ("published", "modified"):
        return {"error": f"date_type must be 'published' or 'modified', got {date_type!r}"}
    if source == "nvd":
        return await nvd.search(_http, start_date, end_date, date_type)
    if source == "ghsa":
        return await ghsa.search(_http, start_date, end_date, date_type)
    if source == "osv":
        return {"error": "OSV does not support date-range queries; use source 'nvd' or 'ghsa'"}
    return {"error": f"unknown source {source!r} (expected nvd, ghsa, or osv)"}


@traced("tool.get_epss")
async def _get_epss(cve_ids: list[str]) -> list[dict]:
    return await epss.get_scores(_http, cve_ids)


@traced("tool.get_kev")
async def _get_kev(cve_id: str | None) -> dict:
    return _kev.lookup(cve_id) if cve_id else _kev.summary()


@mcp.tool()
async def get_vulnerability(vuln_id: str) -> dict:
    """Fetch one vulnerability by CVE or GHSA identifier. Returns normalized JSON
    (description, severity/CVSS, CWEs, affected packages/CPEs, references)."""
    return await _get_vulnerability(vuln_id)


@mcp.tool()
async def search_by_date_range(
    source: str, start_date: str, end_date: str, date_type: str = "published"
) -> list | dict:
    """Search vulnerabilities by date range. source: nvd|ghsa. date_type:
    published|modified. Dates are YYYY-MM-DD."""
    return await _search_by_date_range(source, start_date, end_date, date_type)


@mcp.tool()
async def get_epss(cve_ids: list[str]) -> list[dict]:
    """Fetch EPSS exploit-probability scores and percentiles for a list of CVE ids."""
    return await _get_epss(cve_ids)


@mcp.tool()
async def get_kev(cve_id: str | None = None) -> dict:
    """Check the CISA Known Exploited Vulnerabilities catalog (local cache).
    With cve_id: that entry or listed=false. Without: catalog summary."""
    return await _get_kev(cve_id)


def main() -> None:
    setup_logging()
    mcp.settings.host = os.environ.get("MCP_HOST", "0.0.0.0")
    mcp.settings.port = int(os.environ.get("MCP_PORT", "8080"))
    log.info("starting vuln-data MCP server (SSE) on %s:%s", mcp.settings.host, mcp.settings.port)
    mcp.run(transport="sse")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run the full mcp-server suite**

Run: `cd mcp-server && uv run pytest -v`
Expected: all tests PASS.

- [ ] **Step 5: Smoke-test SSE startup**

```bash
cd mcp-server && KEV_DB_PATH=/tmp/kev-smoke.sqlite KEV_REFRESH_INTERVAL=24h uv run python -c "
from vulnmcp.server import mcp
app = mcp.sse_app()
print('sse app ok:', app is not None)
"
```

Expected output: `sse app ok: True`

- [ ] **Step 6: Commit**

```bash
git add mcp-server
git commit -m "feat: FastMCP SSE server with vuln tools and KEV refresh loop"
```

---

### Task 6: MCP server Dockerfile

**Files:**
- Create: `mcp-server/Dockerfile`
- Create: `.dockerignore` (repo root)

**Interfaces:**
- Consumes: Task 5's `python -m vulnmcp.server` entrypoint.
- Produces: image built with **repo root as build context** (`docker build -f mcp-server/Dockerfile .`) — the compose file in Task 19 relies on this.

- [ ] **Step 1: Write the Dockerfile and .dockerignore**

`.dockerignore` (repo root):

```
**/.venv
**/node_modules
**/__pycache__
**/.pytest_cache
frontend/out
docs
.git
```

`mcp-server/Dockerfile`:

```dockerfile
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
```

- [ ] **Step 2: Build to verify (skip if docker unavailable)**

Run: `docker build -f mcp-server/Dockerfile -t cveworkbench-mcp:dev .`
Expected: image builds successfully. If docker is not available in this environment, verify `mcp-server/uv.lock` exists and paths in the Dockerfile match the repo, then continue.

- [ ] **Step 3: Commit**

```bash
git add mcp-server/Dockerfile .dockerignore
git commit -m "chore: MCP server Dockerfile"
```

---

### Task 7: Agent scaffold and tracing callback handler

**Files:**
- Create: `agent/pyproject.toml`
- Create: `agent/src/cveagent/__init__.py` (empty)
- Create: `agent/src/cveagent/tracing.py`
- Create: `agent/tests/__init__.py` (empty)
- Test: `agent/tests/test_tracing.py`

**Interfaces:**
- Produces: `tracing.setup_logging() -> None` (same semantics as Task 1); `tracing.TraceCallbackHandler` — a LangChain `AsyncCallbackHandler` logging every LLM/tool call with `duration_ms` at INFO and payloads at DEBUG.

- [ ] **Step 1: Create the project**

`agent/pyproject.toml`:

```toml
[project]
name = "cveagent"
version = "0.1.0"
description = "Agentic orchestrator for CVE research and triage"
requires-python = ">=3.12"
dependencies = [
    "fastapi>=0.115",
    "uvicorn>=0.30",
    "sse-starlette>=2.1",
    "langgraph>=0.3",
    "langchain-openai>=0.3",
    "langchain-mcp-adapters>=0.1",
    "langchain-tavily>=0.2",
    "pydantic>=2.7",
    "httpx>=0.27",
]

[dependency-groups]
dev = [
    "pytest>=8.3",
    "pytest-asyncio>=0.25",
]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/cveagent"]

[tool.pytest.ini_options]
asyncio_mode = "auto"
testpaths = ["tests"]
```

Create empty `agent/src/cveagent/__init__.py` and `agent/tests/__init__.py`, then:

```bash
cd agent && uv sync
```

Expected: `.venv` created, `uv.lock` written.

- [ ] **Step 2: Write the failing test**

`agent/tests/test_tracing.py`:

```python
import logging
from uuid import uuid4

from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, LLMResult

from cveagent.tracing import TraceCallbackHandler


async def test_llm_calls_logged_with_duration(caplog):
    handler = TraceCallbackHandler()
    run_id = uuid4()
    result = LLMResult(
        generations=[[ChatGeneration(message=AIMessage(content="hi"))]],
        llm_output={"token_usage": {"total_tokens": 5}},
    )
    with caplog.at_level(logging.INFO):
        await handler.on_chat_model_start({}, [[]], run_id=run_id)
        await handler.on_llm_end(result, run_id=run_id)
    messages = [r.getMessage() for r in caplog.records]
    assert any("llm call start" in m for m in messages)
    assert any("duration_ms" in m for m in messages)


async def test_tool_calls_logged_with_duration(caplog):
    handler = TraceCallbackHandler()
    run_id = uuid4()
    with caplog.at_level(logging.DEBUG):
        await handler.on_tool_start({"name": "get_vulnerability"}, "CVE-2024-3094", run_id=run_id)
        await handler.on_tool_end("{}", run_id=run_id)
    messages = [r.getMessage() for r in caplog.records]
    assert any("get_vulnerability" in m for m in messages)
    assert any("duration_ms" in m for m in messages)
    assert any("CVE-2024-3094" in m for m in messages)  # DEBUG payload
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd agent && uv run pytest -v`
Expected: FAIL — `cveagent.tracing` missing.

- [ ] **Step 4: Implement tracing**

`agent/src/cveagent/tracing.py`:

```python
"""Logging setup and a LangChain callback handler that traces LLM/tool calls."""
import logging
import os
import time
from uuid import UUID

from langchain_core.callbacks import AsyncCallbackHandler

log = logging.getLogger("cveagent.trace")


def setup_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


class TraceCallbackHandler(AsyncCallbackHandler):
    """Logs every LLM and tool call with timings; DEBUG adds full payloads."""

    def __init__(self) -> None:
        self._starts: dict[UUID, float] = {}

    def _elapsed_ms(self, run_id: UUID) -> float:
        return (time.perf_counter() - self._starts.pop(run_id, time.perf_counter())) * 1000

    async def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs):
        self._starts[run_id] = time.perf_counter()
        log.info("llm call start run_id=%s", run_id)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("llm input run_id=%s messages=%r", run_id, messages)

    async def on_llm_end(self, response, *, run_id, **kwargs):
        usage = (response.llm_output or {}).get("token_usage")
        log.info(
            "llm call end run_id=%s duration_ms=%.1f usage=%s",
            run_id, self._elapsed_ms(run_id), usage,
        )
        if log.isEnabledFor(logging.DEBUG):
            log.debug("llm output run_id=%s response=%r", run_id, response)

    async def on_llm_error(self, error, *, run_id, **kwargs):
        log.info(
            "llm call failed run_id=%s duration_ms=%.1f error=%r",
            run_id, self._elapsed_ms(run_id), error,
        )

    async def on_tool_start(self, serialized, input_str, *, run_id, **kwargs):
        self._starts[run_id] = time.perf_counter()
        log.info("tool start name=%s run_id=%s", (serialized or {}).get("name"), run_id)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("tool input run_id=%s input=%s", run_id, input_str)

    async def on_tool_end(self, output, *, run_id, **kwargs):
        log.info("tool end run_id=%s duration_ms=%.1f", run_id, self._elapsed_ms(run_id))
        if log.isEnabledFor(logging.DEBUG):
            log.debug("tool output run_id=%s output=%r", run_id, output)

    async def on_tool_error(self, error, *, run_id, **kwargs):
        log.info(
            "tool failed run_id=%s duration_ms=%.1f error=%r",
            run_id, self._elapsed_ms(run_id), error,
        )
```

- [ ] **Step 5: Run test to verify it passes**

Run: `cd agent && uv run pytest -v`
Expected: 2 tests PASS.

- [ ] **Step 6: Commit**

```bash
git add agent
git commit -m "feat: agent scaffold with tracing callback handler"
```

---

### Task 8: LLM provider scaffolding (OpenRouter first)

**Files:**
- Create: `agent/src/cveagent/providers/__init__.py`
- Create: `agent/src/cveagent/providers/base.py`
- Create: `agent/src/cveagent/providers/openrouter.py`
- Test: `agent/tests/test_providers.py`

**Interfaces:**
- Produces: `providers.base.LLMProvider` (ABC, class attr `name: str`, abstract `get_chat_model() -> BaseChatModel`); `providers.base.register(cls)` decorator; `providers.base.get_provider(name=None) -> LLMProvider` (name defaults to `LLM_PROVIDER` env or `"openrouter"`); `providers.base.ProviderConfigError`. Importing `cveagent.providers` registers all built-in providers.

- [ ] **Step 1: Write the failing tests**

`agent/tests/test_providers.py`:

```python
import pytest
from langchain_core.language_models.chat_models import BaseChatModel

from cveagent.providers import get_provider
from cveagent.providers.base import ProviderConfigError


def test_openrouter_requires_token(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_TOKEN", raising=False)
    with pytest.raises(ProviderConfigError, match="OPENROUTER_API_TOKEN"):
        get_provider("openrouter")


def test_openrouter_builds_chat_model(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    monkeypatch.setenv("LLM_MODEL", "anthropic/claude-sonnet-4.5")
    model = get_provider("openrouter").get_chat_model()
    assert isinstance(model, BaseChatModel)
    assert model.model_name == "anthropic/claude-sonnet-4.5"


def test_provider_selected_from_env(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    assert get_provider().name == "openrouter"


def test_unknown_provider_rejected():
    with pytest.raises(ProviderConfigError, match="unknown"):
        get_provider("does-not-exist")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd agent && uv run pytest tests/test_providers.py -v`
Expected: FAIL — import errors.

- [ ] **Step 3: Implement providers**

`agent/src/cveagent/providers/base.py`:

```python
"""LLM provider scaffolding: subclass LLMProvider + @register to add a backend."""
import os
from abc import ABC, abstractmethod

from langchain_core.language_models.chat_models import BaseChatModel


class ProviderConfigError(Exception):
    """Provider is missing required configuration (e.g. credentials)."""


class LLMProvider(ABC):
    name: str

    @abstractmethod
    def get_chat_model(self) -> BaseChatModel: ...


_REGISTRY: dict[str, type[LLMProvider]] = {}


def register(cls: type[LLMProvider]) -> type[LLMProvider]:
    _REGISTRY[cls.name] = cls
    return cls


def get_provider(name: str | None = None) -> LLMProvider:
    name = name or os.environ.get("LLM_PROVIDER", "openrouter")
    if name not in _REGISTRY:
        raise ProviderConfigError(
            f"unknown LLM provider {name!r}; available: {sorted(_REGISTRY)}"
        )
    return _REGISTRY[name]()
```

`agent/src/cveagent/providers/openrouter.py`:

```python
"""OpenRouter provider: OpenAI-compatible chat completions at openrouter.ai."""
import os

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_openai import ChatOpenAI

from .base import LLMProvider, ProviderConfigError, register

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


@register
class OpenRouterProvider(LLMProvider):
    name = "openrouter"

    def __init__(self) -> None:
        self.api_key = os.environ.get("OPENROUTER_API_TOKEN")
        if not self.api_key:
            raise ProviderConfigError("OPENROUTER_API_TOKEN environment variable is not set")
        self.model = os.environ.get("LLM_MODEL", "anthropic/claude-sonnet-4.5")

    def get_chat_model(self) -> BaseChatModel:
        return ChatOpenAI(
            base_url=OPENROUTER_BASE_URL,
            api_key=self.api_key,
            model=self.model,
            temperature=0,
            streaming=True,
        )
```

`agent/src/cveagent/providers/__init__.py`:

```python
from . import openrouter  # noqa: F401  (imports register the built-in providers)
from .base import LLMProvider, ProviderConfigError, get_provider, register

__all__ = ["LLMProvider", "ProviderConfigError", "get_provider", "register"]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd agent && uv run pytest tests/test_providers.py -v`
Expected: 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add agent
git commit -m "feat: LLM provider registry with OpenRouter implementation"
```

---

### Task 9: Bearer token auth

**Files:**
- Create: `agent/src/cveagent/auth.py`
- Test: `agent/tests/test_auth.py`

**Interfaces:**
- Produces: `auth.init_token() -> str` (uses `AGENT_BEARER_TOKEN` env if set, else `secrets.token_urlsafe(32)`; **logs the active token at INFO**); `auth.get_token() -> str` (lazily initializes); `auth.require_bearer` — FastAPI dependency raising 401 on bad/missing `Authorization` header.

- [ ] **Step 1: Write the failing tests**

`agent/tests/test_auth.py`:

```python
import logging

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from cveagent import auth


def test_env_token_pinned(monkeypatch, caplog):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "pinned-token")
    with caplog.at_level(logging.INFO):
        token = auth.init_token()
    assert token == "pinned-token"
    assert any("pinned-token" in r.getMessage() for r in caplog.records)


def test_random_token_generated_and_logged(monkeypatch, caplog):
    monkeypatch.delenv("AGENT_BEARER_TOKEN", raising=False)
    with caplog.at_level(logging.INFO):
        token = auth.init_token()
    assert len(token) >= 32
    assert any(token in r.getMessage() for r in caplog.records)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "pinned-token")
    auth.init_token()
    app = FastAPI()

    @app.get("/protected", dependencies=[Depends(auth.require_bearer)])
    def protected():
        return {"ok": True}

    return TestClient(app)


def test_missing_header_rejected(client):
    assert client.get("/protected").status_code == 401


def test_wrong_token_rejected(client):
    resp = client.get("/protected", headers={"Authorization": "Bearer nope"})
    assert resp.status_code == 401


def test_correct_token_accepted(client):
    resp = client.get("/protected", headers={"Authorization": "Bearer pinned-token"})
    assert resp.status_code == 200
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd agent && uv run pytest tests/test_auth.py -v`
Expected: FAIL — `cveagent.auth` missing.

- [ ] **Step 3: Implement auth**

`agent/src/cveagent/auth.py`:

```python
"""Bearer-token auth for the agent API. The token is logged at startup."""
import logging
import os
import secrets

from fastapi import Header, HTTPException

log = logging.getLogger("cveagent.auth")

_token: str | None = None


def init_token() -> str:
    global _token
    _token = os.environ.get("AGENT_BEARER_TOKEN") or secrets.token_urlsafe(32)
    log.info("agent bearer token (send as 'Authorization: Bearer <token>'): %s", _token)
    return _token


def get_token() -> str:
    return _token if _token is not None else init_token()


async def require_bearer(authorization: str = Header(default="")) -> None:
    if not secrets.compare_digest(authorization, f"Bearer {get_token()}"):
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd agent && uv run pytest tests/test_auth.py -v`
Expected: 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add agent
git commit -m "feat: bearer token auth with startup logging"
```

---

### Task 10: Triage output parsing and validation

**Files:**
- Create: `agent/src/cveagent/triage.py`
- Test: `agent/tests/test_triage.py`

**Interfaces:**
- Produces: `triage.TriageRow` (pydantic model: `id: str`, `priority: Literal["P0","P1","P2","IGNORE"]` — `IGNORED` normalized to `IGNORE`, `vendor: str = ""`, `product: str = ""`, `versions: list[str] = []`, `summary: str = ""`, `desc: str = ""`); `triage.parse_triage_output(text: str) -> list[dict]` (rows failing validation become `{"id": ..., "error": ...}`); `triage.TriageParseError` raised when no JSON list can be extracted at all.

- [ ] **Step 1: Write the failing tests**

`agent/tests/test_triage.py`:

```python
import pytest

from cveagent.triage import TriageParseError, parse_triage_output

GOOD_OUTPUT = """Here is the triage result:
```json
[
  {"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
   "product": "log4j-core", "versions": ["<2.3.1"],
   "summary": "Log4Shell RCE", "desc": "JNDI lookup allows RCE."},
  {"id": "CVE-2024-0001", "priority": "IGNORED", "vendor": "vendorco",
   "product": "appliance", "versions": [], "summary": "Appliance bug", "desc": "Hardware only."}
]
```"""


def test_parses_and_normalizes_rows():
    rows = parse_triage_output(GOOD_OUTPUT)
    assert rows[0]["id"] == "CVE-2021-44228"
    assert rows[0]["priority"] == "P0"
    assert rows[1]["priority"] == "IGNORE"  # IGNORED normalized


def test_invalid_row_flagged_not_dropped():
    text = '[{"id": "CVE-2020-1", "priority": "P9"}, {"id": "CVE-2020-2", "priority": "P1"}]'
    rows = parse_triage_output(text)
    assert len(rows) == 2
    assert "error" in rows[0]
    assert rows[0]["id"] == "CVE-2020-1"
    assert rows[1]["priority"] == "P1"


def test_unparseable_output_raises():
    with pytest.raises(TriageParseError):
        parse_triage_output("I could not triage anything, sorry.")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd agent && uv run pytest tests/test_triage.py -v`
Expected: FAIL — `cveagent.triage` missing.

- [ ] **Step 3: Implement triage parsing**

`agent/src/cveagent/triage.py`:

```python
"""Parse and validate the triage agent's JSON output."""
import json
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator


class TriageParseError(Exception):
    """No JSON list could be extracted from the model output."""


class TriageRow(BaseModel):
    id: str
    priority: Literal["P0", "P1", "P2", "IGNORE"]
    vendor: str = ""
    product: str = ""
    versions: list[str] = Field(default_factory=list)
    summary: str = ""
    desc: str = ""

    @field_validator("priority", mode="before")
    @classmethod
    def _normalize_priority(cls, value):
        text = str(value).strip().upper()
        return "IGNORE" if text == "IGNORED" else text


def _extract_json_list(text: str) -> list:
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end <= start:
        raise TriageParseError("no JSON list found in model output")
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise TriageParseError(f"JSON parse failed: {exc}") from exc
    if not isinstance(data, list):
        raise TriageParseError("top-level JSON value is not a list")
    return data


def parse_triage_output(text: str) -> list[dict]:
    rows: list[dict] = []
    for item in _extract_json_list(text):
        try:
            rows.append(TriageRow.model_validate(item).model_dump())
        except ValidationError as exc:
            row_id = item.get("id", "?") if isinstance(item, dict) else "?"
            rows.append({"id": str(row_id), "error": str(exc)})
    return rows
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd agent && uv run pytest tests/test_triage.py -v`
Expected: 3 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add agent
git commit -m "feat: triage JSON parsing with per-row validation"
```

---

### Task 11: Agent runner (LangGraph + MCP + Tavily, streamed events)

**Files:**
- Create: `agent/src/cveagent/runner.py`
- Test: `agent/tests/test_runner.py`

**Interfaces:**
- Consumes: `get_provider` (Task 8), `TraceCallbackHandler` (Task 7), `parse_triage_output`/`TriageParseError` (Task 10).
- Produces: `runner.run_agent(mode: str, user_input: str, *, model=None, tools=None) -> AsyncIterator[dict]` yielding dicts `{"event": <status|token|tool_call|result|error>, "data": {...}}` — always terminating with `result` or `error`; `runner.build_tools(mode) -> list` (MCP tools; + Tavily extract/search in research mode); `runner.load_prompt(mode) -> str`.

- [ ] **Step 1: Write the failing tests**

`agent/tests/test_runner.py`:

```python
import json

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk

from cveagent import runner


class StubAgent:
    def __init__(self, events):
        self._events = events

    async def astream_events(self, *args, **kwargs):
        for ev in self._events:
            yield ev


def make_events(final_text):
    return [
        {
            "event": "on_tool_start",
            "name": "get_vulnerability",
            "run_id": "r1",
            "data": {"input": {"vuln_id": "CVE-2024-3094"}},
        },
        {
            "event": "on_tool_end",
            "name": "get_vulnerability",
            "run_id": "r1",
            "data": {"output": '{"id": "CVE-2024-3094"}'},
        },
        {"event": "on_chat_model_stream", "data": {"chunk": AIMessageChunk(content="Analyzing ")}},
        {
            "event": "on_chain_end",
            "name": "LangGraph",
            "data": {"output": {"messages": [AIMessage(content=final_text)]}},
        },
    ]


@pytest.fixture
def prompts(monkeypatch, tmp_path):
    (tmp_path / "cve-analyzer.md").write_text("You are a research analyst.")
    (tmp_path / "cve-triage.md").write_text("You are a triage analyst.")
    monkeypatch.setenv("PROMPTS_DIR", str(tmp_path))


async def collect(gen):
    return [ev async for ev in gen]


async def test_research_stream_event_order(monkeypatch, prompts):
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events("# Report"))
    )
    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))
    kinds = [e["event"] for e in events]
    assert kinds == ["status", "status", "tool_call", "tool_call", "token", "result"]
    assert events[2]["data"]["phase"] == "start"
    assert "duration_ms" in events[3]["data"]
    assert events[4]["data"]["text"] == "Analyzing "
    assert events[-1]["data"]["markdown"] == "# Report"


async def test_triage_result_is_validated_rows(monkeypatch, prompts):
    final = json.dumps(
        [{"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
          "product": "log4j-core", "versions": ["<2.3.1"], "summary": "s", "desc": "d"}]
    )
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events(final))
    )
    events = await collect(runner.run_agent("triage", "CVE-2021-44228", model=object(), tools=[]))
    assert events[-1]["event"] == "result"
    assert events[-1]["data"]["rows"][0]["priority"] == "P0"


async def test_failure_yields_terminal_error(monkeypatch, prompts):
    def boom(*a, **k):
        raise RuntimeError("model exploded")

    monkeypatch.setattr(runner, "create_react_agent", boom)
    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))
    assert events[-1]["event"] == "error"
    assert "model exploded" in events[-1]["data"]["message"]


def test_load_prompt_reads_mode_file(prompts):
    assert runner.load_prompt("research") == "You are a research analyst."
    assert runner.load_prompt("triage") == "You are a triage analyst."
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd agent && uv run pytest tests/test_runner.py -v`
Expected: FAIL — `cveagent.runner` missing.

- [ ] **Step 3: Implement the runner**

`agent/src/cveagent/runner.py`:

```python
"""Builds and streams LangGraph ReAct agents for research and triage modes."""
import logging
import os
import time
from pathlib import Path
from typing import AsyncIterator

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent

from .providers import get_provider
from .tracing import TraceCallbackHandler
from .triage import TriageParseError, parse_triage_output

log = logging.getLogger("cveagent.runner")

PROMPT_FILES = {"research": "cve-analyzer.md", "triage": "cve-triage.md"}


def load_prompt(mode: str) -> str:
    prompts_dir = Path(os.environ.get("PROMPTS_DIR", "/app/prompts"))
    return (prompts_dir / PROMPT_FILES[mode]).read_text()


async def build_tools(mode: str) -> list:
    client = MultiServerMCPClient(
        {
            "vulndata": {
                "url": os.environ.get("MCP_SERVER_URL", "http://mcp-server:8080/sse"),
                "transport": "sse",
            }
        }
    )
    tools = await client.get_tools()
    if mode == "research":
        # Tavily extract resolves reference URLs; search finds newly published resources.
        if os.environ.get("TAVILY_API_KEY"):
            from langchain_tavily import TavilyExtract, TavilySearch

            tools += [TavilyExtract(), TavilySearch(max_results=5)]
        else:
            log.warning("TAVILY_API_KEY not set; research mode runs without web extract/search")
    return tools


def _text_of(message_or_chunk) -> str:
    content = getattr(message_or_chunk, "content", "")
    if isinstance(content, str):
        return content
    return "".join(p.get("text", "") for p in content if isinstance(p, dict))


def _summarize(value, limit: int = 500) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


async def _repair_triage_json(model, raw_text: str, error: Exception) -> list[dict]:
    message = await model.ainvoke(
        [
            ("system", "You repair malformed JSON. Return only the corrected JSON list, no prose."),
            ("user", f"This output failed to parse ({error}):\n\n{raw_text}"),
        ]
    )
    return parse_triage_output(_text_of(message))


async def run_agent(
    mode: str, user_input: str, *, model=None, tools=None
) -> AsyncIterator[dict]:
    """Yields SSE-ready events; always terminates with 'result' or 'error'."""
    try:
        yield {"event": "status", "data": {"message": "connecting to tools"}}
        if tools is None:
            tools = await build_tools(mode)
        if model is None:
            model = get_provider().get_chat_model()
        agent = create_react_agent(model, tools, prompt=load_prompt(mode))
        yield {"event": "status", "data": {"message": "analyzing"}}

        final_text = ""
        starts: dict[str, float] = {}
        config = {"callbacks": [TraceCallbackHandler()], "recursion_limit": 50}
        async for ev in agent.astream_events(
            {"messages": [("user", user_input)]}, version="v2", config=config
        ):
            kind = ev["event"]
            if kind == "on_chat_model_stream":
                text = _text_of(ev["data"]["chunk"])
                if text:
                    yield {"event": "token", "data": {"text": text}}
            elif kind == "on_tool_start":
                starts[ev["run_id"]] = time.perf_counter()
                yield {
                    "event": "tool_call",
                    "data": {
                        "phase": "start",
                        "name": ev["name"],
                        "input": _summarize(ev["data"].get("input")),
                    },
                }
            elif kind == "on_tool_end":
                elapsed = time.perf_counter() - starts.pop(ev["run_id"], time.perf_counter())
                yield {
                    "event": "tool_call",
                    "data": {
                        "phase": "end",
                        "name": ev["name"],
                        "duration_ms": round(elapsed * 1000, 1),
                        "output": _summarize(ev["data"].get("output")),
                    },
                }
            elif kind == "on_chain_end" and ev.get("name") == "LangGraph":
                messages = ev["data"]["output"]["messages"]
                final_text = _text_of(messages[-1]) if messages else ""

        if mode == "triage":
            try:
                rows = parse_triage_output(final_text)
            except TriageParseError as exc:
                log.warning("triage parse failed (%s); attempting one repair", exc)
                rows = await _repair_triage_json(model, final_text, exc)
            yield {"event": "result", "data": {"rows": rows}}
        else:
            yield {"event": "result", "data": {"markdown": final_text}}
    except Exception as exc:
        log.exception("agent run failed (mode=%s)", mode)
        yield {"event": "error", "data": {"message": str(exc)}}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd agent && uv run pytest tests/test_runner.py -v`
Expected: 4 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add agent
git commit -m "feat: streaming LangGraph runner with MCP and Tavily tools"
```

---

### Task 12: FastAPI app with SSE endpoints

**Files:**
- Create: `agent/src/cveagent/app.py`
- Test: `agent/tests/test_app.py`

**Interfaces:**
- Consumes: `run_agent` (Task 11), `require_bearer`/`init_token` (Task 9), `setup_logging` (Task 7).
- Produces: `app.app` (FastAPI instance) with `POST /api/research` (`{"id": str}`), `POST /api/triage` (`{"ids": [str]}`) — both bearer-protected, returning `text/event-stream`; `GET /healthz` open; `app.main()` running uvicorn on `AGENT_HOST:AGENT_PORT` (default `0.0.0.0:8000`). Runnable as `python -m cveagent.app`.

- [ ] **Step 1: Write the failing tests**

`agent/tests/test_app.py`:

```python
import httpx
import pytest
from httpx import ASGITransport

from cveagent import auth
from cveagent import app as app_module


async def fake_run_agent(mode, user_input, **kwargs):
    yield {"event": "status", "data": {"message": "analyzing"}}
    yield {"event": "result", "data": {"markdown": f"# {mode}: {user_input}"}}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "test-token")
    auth.init_token()
    monkeypatch.setattr(app_module, "run_agent", fake_run_agent)
    transport = ASGITransport(app=app_module.app)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


async def test_healthz_open(client):
    async with client as c:
        resp = await c.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


async def test_research_requires_token(client):
    async with client as c:
        resp = await c.post("/api/research", json={"id": "CVE-2024-3094"})
    assert resp.status_code == 401


async def test_research_streams_sse(client):
    async with client as c:
        async with c.stream(
            "POST",
            "/api/research",
            json={"id": "CVE-2024-3094"},
            headers={"Authorization": "Bearer test-token"},
        ) as resp:
            body = "".join([chunk async for chunk in resp.aiter_text()])
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert "event: status" in body
    assert "event: result" in body
    assert "CVE-2024-3094" in body


async def test_triage_joins_ids(client):
    async with client as c:
        async with c.stream(
            "POST",
            "/api/triage",
            json={"ids": [" CVE-2021-44228 ", "", "GHSA-jfh8-c2jp-5v3q"]},
            headers={"Authorization": "Bearer test-token"},
        ) as resp:
            body = "".join([chunk async for chunk in resp.aiter_text()])
    assert "CVE-2021-44228\\nGHSA-jfh8-c2jp-5v3q" in body
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd agent && uv run pytest tests/test_app.py -v`
Expected: FAIL — `cveagent.app` missing.

- [ ] **Step 3: Implement the app**

`agent/src/cveagent/app.py`:

```python
"""FastAPI app: bearer-protected SSE endpoints for research and triage runs."""
import json
import os

import uvicorn
from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from .auth import init_token, require_bearer
from .runner import run_agent
from .tracing import setup_logging

app = FastAPI(title="cveworkbench-agent")


class ResearchRequest(BaseModel):
    id: str


class TriageRequest(BaseModel):
    ids: list[str]


async def _to_sse(events):
    async for ev in events:
        yield {"event": ev["event"], "data": json.dumps(ev["data"])}


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.post("/api/research", dependencies=[Depends(require_bearer)])
async def research(req: ResearchRequest):
    return EventSourceResponse(_to_sse(run_agent("research", req.id.strip())))


@app.post("/api/triage", dependencies=[Depends(require_bearer)])
async def triage(req: TriageRequest):
    ids = [i.strip() for i in req.ids if i.strip()]
    return EventSourceResponse(_to_sse(run_agent("triage", "\n".join(ids))))


def main() -> None:
    setup_logging()
    init_token()
    uvicorn.run(
        app,
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8000")),
    )


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run the full agent suite**

Run: `cd agent && uv run pytest -v`
Expected: all tests PASS.

- [ ] **Step 5: Commit**

```bash
git add agent
git commit -m "feat: FastAPI SSE endpoints for research and triage"
```

---

### Task 13: Agent Dockerfile

**Files:**
- Create: `agent/Dockerfile`

**Interfaces:**
- Consumes: Task 12's `python -m cveagent.app` entrypoint; `prompts/` at repo root.
- Produces: image built with **repo root as build context** (`docker build -f agent/Dockerfile .`) that bakes `prompts/` into `/app/prompts`.

- [ ] **Step 1: Write the Dockerfile**

`agent/Dockerfile`:

```dockerfile
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1

COPY agent/pyproject.toml agent/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY agent/src ./src
RUN uv sync --frozen --no-dev

COPY prompts /app/prompts

EXPOSE 8000

CMD ["uv", "run", "--no-sync", "python", "-m", "cveagent.app"]
```

- [ ] **Step 2: Build to verify (skip if docker unavailable)**

Run: `docker build -f agent/Dockerfile -t cveworkbench-agent:dev .`
Expected: image builds. If docker is unavailable, verify `agent/uv.lock` exists and the paths match, then continue.

- [ ] **Step 3: Commit**

```bash
git add agent/Dockerfile
git commit -m "chore: agent Dockerfile with baked-in prompts"
```

---

### Task 14: Electron + React frontend scaffold with settings persistence

**Files:**
- Create: `frontend/package.json`
- Create: `frontend/electron.vite.config.ts`
- Create: `frontend/tsconfig.json`
- Create: `frontend/src/main/index.ts`
- Create: `frontend/src/preload/index.ts`
- Create: `frontend/src/renderer/index.html`
- Create: `frontend/src/renderer/src/global.d.ts`
- Create: `frontend/src/renderer/src/main.tsx`
- Create: `frontend/src/renderer/src/App.tsx`
- Create: `frontend/src/renderer/src/styles.css`

**Interfaces:**
- Produces: `window.cveworkbench` preload API: `getSettings(): Promise<Settings>`, `setSettings(s: Settings): Promise<void>`, `exportPdf(html: string, defaultName: string): Promise<{saved: boolean, filePath?: string}>` (export-pdf IPC implemented in Task 19; the channel is registered now). `Settings = { host: string; port: number; tls: boolean; token: string }`. React `App` with Research/Triage/Settings navigation — views are placeholder divs replaced in Tasks 16–18.

- [ ] **Step 1: Create the project files**

`frontend/package.json`:

```json
{
  "name": "cveworkbench",
  "version": "0.1.0",
  "description": "CVE triage and research workbench",
  "main": "out/main/index.js",
  "type": "module",
  "scripts": {
    "dev": "electron-vite dev",
    "build": "electron-vite build",
    "start": "electron-vite preview",
    "test": "vitest run",
    "typecheck": "tsc --noEmit"
  },
  "dependencies": {
    "electron-store": "^10.0.0",
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-markdown": "^9.0.1",
    "remark-gfm": "^4.0.0"
  },
  "devDependencies": {
    "@types/node": "^22.0.0",
    "@types/react": "^18.3.3",
    "@types/react-dom": "^18.3.0",
    "@vitejs/plugin-react": "^4.3.1",
    "electron": "^33.0.0",
    "electron-vite": "^2.3.0",
    "typescript": "^5.6.2",
    "vite": "^5.4.0",
    "vitest": "^2.1.0"
  }
}
```

`frontend/electron.vite.config.ts`:

```ts
import { defineConfig } from 'electron-vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  main: {},
  preload: {},
  renderer: { plugins: [react()] }
})
```

`frontend/tsconfig.json`:

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "strict": true,
    "skipLibCheck": true,
    "esModuleInterop": true,
    "types": ["node"]
  },
  "include": ["src"]
}
```

`frontend/src/main/index.ts`:

```ts
import { app, BrowserWindow, ipcMain } from 'electron'
import Store from 'electron-store'
import { join } from 'node:path'

export type Settings = { host: string; port: number; tls: boolean; token: string }

const store = new Store<{ settings: Settings }>({
  defaults: { settings: { host: 'localhost', port: 8000, tls: false, token: '' } }
})

ipcMain.handle('settings:get', () => store.get('settings'))
ipcMain.handle('settings:set', (_event, settings: Settings) => {
  store.set('settings', settings)
})
// Registered now so the preload API is stable; implemented in the PDF export task.
ipcMain.handle('export-pdf', async () => ({ saved: false }))

function createWindow(): void {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    webPreferences: { preload: join(__dirname, '../preload/index.mjs'), sandbox: false }
  })
  if (process.env.ELECTRON_RENDERER_URL) {
    win.loadURL(process.env.ELECTRON_RENDERER_URL)
  } else {
    win.loadFile(join(__dirname, '../renderer/index.html'))
  }
}

app.whenReady().then(() => {
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
```

`frontend/src/preload/index.ts`:

```ts
import { contextBridge, ipcRenderer } from 'electron'

contextBridge.exposeInMainWorld('cveworkbench', {
  getSettings: () => ipcRenderer.invoke('settings:get'),
  setSettings: (settings: unknown) => ipcRenderer.invoke('settings:set', settings),
  exportPdf: (html: string, defaultName: string) =>
    ipcRenderer.invoke('export-pdf', html, defaultName)
})
```

`frontend/src/renderer/index.html`:

```html
<!doctype html>
<html>
  <head>
    <meta charset="UTF-8" />
    <meta http-equiv="Content-Security-Policy"
          content="default-src 'self'; connect-src 'self' http: https:; style-src 'self' 'unsafe-inline'" />
    <title>CVE Workbench</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
```

`frontend/src/renderer/src/global.d.ts`:

```ts
export type Settings = { host: string; port: number; tls: boolean; token: string }

declare global {
  interface Window {
    cveworkbench: {
      getSettings(): Promise<Settings>
      setSettings(settings: Settings): Promise<void>
      exportPdf(html: string, defaultName: string): Promise<{ saved: boolean; filePath?: string }>
    }
  }
}
```

`frontend/src/renderer/src/main.tsx`:

```tsx
import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './styles.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
)
```

`frontend/src/renderer/src/App.tsx` (placeholder views, replaced in later tasks):

```tsx
import { useEffect, useState } from 'react'
import type { Settings } from './global'

type Mode = 'research' | 'triage' | 'settings'

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [mode, setMode] = useState<Mode>('research')

  useEffect(() => {
    window.cveworkbench.getSettings().then(setSettings)
  }, [])

  if (!settings) return null

  return (
    <div className="app">
      <nav>
        {(['research', 'triage', 'settings'] as Mode[]).map((m) => (
          <button key={m} className={mode === m ? 'active' : ''} onClick={() => setMode(m)}>
            {m[0].toUpperCase() + m.slice(1)}
          </button>
        ))}
      </nav>
      {mode === 'research' && <div>Research view (Task 17)</div>}
      {mode === 'triage' && <div>Triage view (Task 18)</div>}
      {mode === 'settings' && <div>Settings view (Task 16)</div>}
    </div>
  )
}
```

`frontend/src/renderer/src/styles.css`:

```css
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, sans-serif; color: #1a1a2e; }
.app { display: flex; flex-direction: column; height: 100vh; }
nav { display: flex; gap: 0.5rem; padding: 0.75rem 1rem; border-bottom: 1px solid #ddd; }
nav button { padding: 0.4rem 1rem; border: 1px solid #ccc; background: #fff; border-radius: 6px; cursor: pointer; }
nav button.active { background: #1a1a2e; color: #fff; border-color: #1a1a2e; }
main, .view { flex: 1; overflow: auto; padding: 1rem; }
.error { color: #b00020; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left; font-size: 0.9rem; }
th { background: #f5f5f7; }
tr.clickable { cursor: pointer; }
tr.clickable:hover { background: #f0f4ff; }
.priority-P0 { color: #fff; background: #b00020; padding: 0.1rem 0.5rem; border-radius: 4px; }
.priority-P1 { color: #fff; background: #d2691e; padding: 0.1rem 0.5rem; border-radius: 4px; }
.priority-P2 { color: #1a1a2e; background: #ffd54f; padding: 0.1rem 0.5rem; border-radius: 4px; }
.priority-IGNORE { color: #555; background: #e0e0e0; padding: 0.1rem 0.5rem; border-radius: 4px; }
.timeline { border: 1px solid #e0e0e0; border-radius: 6px; margin: 0.75rem 0; font-size: 0.85rem; }
.timeline summary { padding: 0.4rem 0.75rem; cursor: pointer; background: #f5f5f7; }
.timeline li { padding: 0.15rem 0.75rem; list-style: none; font-family: monospace; }
.markdown { max-width: 60rem; line-height: 1.55; }
.markdown pre { background: #f5f5f7; padding: 0.75rem; overflow-x: auto; border-radius: 6px; }
fieldset { border: 1px solid #ddd; border-radius: 6px; max-width: 28rem; }
label { display: block; margin: 0.5rem 0 0.15rem; font-size: 0.85rem; }
input[type='text'], input[type='number'], input[type='password'], textarea { width: 100%; padding: 0.4rem; border: 1px solid #ccc; border-radius: 4px; font-family: inherit; }
textarea { font-family: monospace; min-height: 10rem; }
.row { display: flex; gap: 0.5rem; align-items: center; margin: 0.75rem 0; }
button.primary { background: #2547d0; color: #fff; border: none; padding: 0.5rem 1.25rem; border-radius: 6px; cursor: pointer; }
button.primary:disabled { background: #9aa7d9; }
```

- [ ] **Step 2: Install and verify build**

```bash
cd frontend && npm install && npm run build
```

Expected: electron-vite builds `out/main`, `out/preload`, `out/renderer` without errors. (`npm run dev` should open the window with the three nav buttons when run interactively.)

- [ ] **Step 3: Commit**

```bash
git add frontend
git commit -m "feat: Electron+React scaffold with persisted settings bridge"
```

---

### Task 15: Frontend API client (SSE parsing + ID validation)

**Files:**
- Create: `frontend/src/renderer/src/api/sse.ts`
- Create: `frontend/src/renderer/src/api/ids.ts`
- Create: `frontend/src/renderer/src/api/client.ts`
- Test: `frontend/src/renderer/src/api/sse.test.ts`
- Test: `frontend/src/renderer/src/api/ids.test.ts`

**Interfaces:**
- Consumes: `Settings` type (Task 14).
- Produces: `sse.createSseParser(onEvent) -> (chunk: string) => void` with `AgentEvent = { event: string; data: any }`; `ids.parseIdList(text) -> { valid: string[]; invalid: string[] }` and `ids.isValidId(id) -> boolean`; `client.baseUrl(settings) -> string`; `client.streamResearch(id, settings, onEvent, signal?)` and `client.streamTriage(ids, settings, onEvent, signal?)` — both POST with `Authorization: Bearer` and feed parsed events to `onEvent`, throwing descriptive errors on 401/connection failure.

- [ ] **Step 1: Write the failing tests**

`frontend/src/renderer/src/api/sse.test.ts`:

```ts
import { describe, expect, it } from 'vitest'
import { createSseParser, type AgentEvent } from './sse'

describe('createSseParser', () => {
  it('parses complete events', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: token\ndata: {"text": "Hello"}\n\n')
    expect(events).toEqual([{ event: 'token', data: { text: 'Hello' } }])
  })

  it('handles events split across chunks', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: result\ndata: {"mark')
    expect(events).toHaveLength(0)
    feed('down": "# Hi"}\n\n')
    expect(events).toEqual([{ event: 'result', data: { markdown: '# Hi' } }])
  })

  it('parses multiple events in one chunk', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: status\ndata: {"message":"a"}\n\nevent: status\ndata: {"message":"b"}\n\n')
    expect(events.map((e) => e.data.message)).toEqual(['a', 'b'])
  })
})
```

`frontend/src/renderer/src/api/ids.test.ts`:

```ts
import { describe, expect, it } from 'vitest'
import { isValidId, parseIdList } from './ids'

describe('parseIdList', () => {
  it('accepts CVE and GHSA ids, one per line', () => {
    const { valid, invalid } = parseIdList('CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\n')
    expect(valid).toEqual(['CVE-2021-44228', 'GHSA-jfh8-c2jp-5v3q'])
    expect(invalid).toEqual([])
  })

  it('ignores blank lines and duplicates, flags garbage', () => {
    const { valid, invalid } = parseIdList('cve-2021-44228\n\nCVE-2021-44228\nnot-an-id\n')
    expect(valid).toEqual(['CVE-2021-44228'])
    expect(invalid).toEqual(['not-an-id'])
  })
})

describe('isValidId', () => {
  it('validates formats', () => {
    expect(isValidId('CVE-2024-3094')).toBe(true)
    expect(isValidId('GHSA-jfh8-c2jp-5v3q')).toBe(true)
    expect(isValidId('CVE-24-1')).toBe(false)
    expect(isValidId('GHSA-tooshort')).toBe(false)
  })
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd frontend && npx vitest run`
Expected: FAIL — modules `./sse` and `./ids` not found.

- [ ] **Step 3: Implement the API modules**

`frontend/src/renderer/src/api/sse.ts`:

```ts
export type AgentEvent = { event: string; data: any }

/** Incremental parser for text/event-stream bodies; safe across chunk boundaries. */
export function createSseParser(onEvent: (ev: AgentEvent) => void): (chunk: string) => void {
  let buffer = ''
  return (chunk: string) => {
    buffer += chunk
    let sep: number
    while ((sep = buffer.indexOf('\n\n')) >= 0) {
      const block = buffer.slice(0, sep)
      buffer = buffer.slice(sep + 2)
      let event = 'message'
      const dataLines: string[] = []
      for (const line of block.split('\n')) {
        if (line.startsWith('event:')) event = line.slice(6).trim()
        else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim())
      }
      if (dataLines.length > 0) onEvent({ event, data: JSON.parse(dataLines.join('\n')) })
    }
  }
}
```

`frontend/src/renderer/src/api/ids.ts`:

```ts
export const CVE_RE = /^CVE-\d{4}-\d{4,}$/i
export const GHSA_RE = /^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$/i

export function isValidId(id: string): boolean {
  return CVE_RE.test(id) || GHSA_RE.test(id)
}

/** CVE ids normalize to uppercase; GHSA ids keep their (lowercase) form. */
export function normalizeId(id: string): string {
  return id.toUpperCase().startsWith('CVE-') ? id.toUpperCase() : id
}

export function parseIdList(text: string): { valid: string[]; invalid: string[] } {
  const seen = new Set<string>()
  const valid: string[] = []
  const invalid: string[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const id = normalizeId(line)
    if (seen.has(id)) continue
    seen.add(id)
    if (isValidId(line)) valid.push(id)
    else invalid.push(line)
  }
  return { valid, invalid }
}
```

`frontend/src/renderer/src/api/client.ts`:

```ts
import type { Settings } from '../global'
import { createSseParser, type AgentEvent } from './sse'

export function baseUrl(settings: Settings): string {
  return `${settings.tls ? 'https' : 'http'}://${settings.host}:${settings.port}`
}

async function streamAgent(
  path: string,
  body: unknown,
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  let resp: Response
  try {
    resp = await fetch(baseUrl(settings) + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${settings.token}`
      },
      body: JSON.stringify(body),
      signal
    })
  } catch (err) {
    throw new Error(`Cannot reach agent at ${baseUrl(settings)} — check host/port in Settings`)
  }
  if (resp.status === 401) throw new Error('Unauthorized — check your bearer token in Settings')
  if (!resp.ok || !resp.body) throw new Error(`Agent request failed: HTTP ${resp.status}`)

  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  const feed = createSseParser(onEvent)
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    feed(decoder.decode(value, { stream: true }))
  }
}

export function streamResearch(
  id: string,
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  return streamAgent('/api/research', { id }, settings, onEvent, signal)
}

export function streamTriage(
  ids: string[],
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  return streamAgent('/api/triage', { ids }, settings, onEvent, signal)
}

export async function testConnection(settings: Settings): Promise<boolean> {
  try {
    const resp = await fetch(`${baseUrl(settings)}/healthz`)
    return resp.ok
  } catch {
    return false
  }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd frontend && npx vitest run && npm run typecheck`
Expected: 5 tests PASS; typecheck clean.

- [ ] **Step 5: Commit**

```bash
git add frontend
git commit -m "feat: SSE streaming API client with id validation"
```

---

### Task 16: Settings view

**Files:**
- Create: `frontend/src/renderer/src/views/SettingsView.tsx`
- Modify: `frontend/src/renderer/src/App.tsx` (replace the settings placeholder)

**Interfaces:**
- Consumes: `Settings` (Task 14), `testConnection` (Task 15).
- Produces: `<SettingsView settings onSave />` — edits host/port/tls/token, "Test connection" hits `/healthz`, Save invokes `onSave(settings)` (App persists via `window.cveworkbench.setSettings`).

- [ ] **Step 1: Implement the view**

`frontend/src/renderer/src/views/SettingsView.tsx`:

```tsx
import { useState } from 'react'
import type { Settings } from '../global'
import { testConnection } from '../api/client'

export default function SettingsView({
  settings,
  onSave
}: {
  settings: Settings
  onSave: (s: Settings) => void
}) {
  const [draft, setDraft] = useState<Settings>({ ...settings })
  const [testResult, setTestResult] = useState<'idle' | 'testing' | 'ok' | 'fail'>('idle')
  const [saved, setSaved] = useState(false)

  const update = (patch: Partial<Settings>) => {
    setDraft((d) => ({ ...d, ...patch }))
    setSaved(false)
    setTestResult('idle')
  }

  const runTest = async () => {
    setTestResult('testing')
    setTestResult((await testConnection(draft)) ? 'ok' : 'fail')
  }

  return (
    <div className="view">
      <h2>Agent Endpoint</h2>
      <fieldset>
        <label>Host</label>
        <input type="text" value={draft.host} onChange={(e) => update({ host: e.target.value })} />
        <label>Port</label>
        <input
          type="number"
          value={draft.port}
          onChange={(e) => update({ port: Number(e.target.value) })}
        />
        <label>
          <input
            type="checkbox"
            checked={draft.tls}
            onChange={(e) => update({ tls: e.target.checked })}
          />{' '}
          Use TLS (https)
        </label>
        <label>Bearer token</label>
        <input
          type="password"
          value={draft.token}
          onChange={(e) => update({ token: e.target.value })}
        />
        <div className="row">
          <button onClick={runTest}>Test connection</button>
          {testResult === 'testing' && <span>testing…</span>}
          {testResult === 'ok' && <span>✓ reachable</span>}
          {testResult === 'fail' && <span className="error">✗ unreachable</span>}
          <button
            className="primary"
            onClick={() => {
              onSave(draft)
              setSaved(true)
            }}
          >
            Save
          </button>
          {saved && <span>saved</span>}
        </div>
      </fieldset>
    </div>
  )
}
```

- [ ] **Step 2: Wire into App**

In `frontend/src/renderer/src/App.tsx`, add the import and replace the settings placeholder:

```tsx
import SettingsView from './views/SettingsView'
```

```tsx
      {mode === 'settings' && (
        <SettingsView
          settings={settings}
          onSave={(s) => {
            setSettings(s)
            window.cveworkbench.setSettings(s)
          }}
        />
      )}
```

- [ ] **Step 3: Verify build and typecheck**

Run: `cd frontend && npm run typecheck && npm run build`
Expected: clean.

- [ ] **Step 4: Commit**

```bash
git add frontend
git commit -m "feat: settings view with connection test"
```

---

### Task 17: Research view with streaming markdown and tool timeline

**Files:**
- Create: `frontend/src/renderer/src/views/ResearchView.tsx`
- Modify: `frontend/src/renderer/src/App.tsx` (replace research placeholder; add `researchId` state + `openResearch` for Task 18)

**Interfaces:**
- Consumes: `streamResearch`, `isValidId` (Task 15), `Settings` (Task 14).
- Produces: `<ResearchView settings initialId />` — streams tokens into live markdown, shows a collapsible tool-call timeline with durations, exposes an Export PDF button calling `window.cveworkbench.exportPdf` (fully implemented in Task 19). If `initialId` is non-empty on mount/change, the analysis starts automatically (this is how triage row-clicks arrive).

- [ ] **Step 1: Implement the view**

`frontend/src/renderer/src/views/ResearchView.tsx`:

```tsx
import { useEffect, useRef, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import type { Settings } from '../global'
import { streamResearch } from '../api/client'
import { isValidId } from '../api/ids'
import { buildPrintHtml } from '../pdf/report'

type ToolCall = { phase: string; name: string; duration_ms?: number; input?: string }

export default function ResearchView({
  settings,
  initialId
}: {
  settings: Settings
  initialId: string
}) {
  const [id, setId] = useState(initialId)
  const [markdown, setMarkdown] = useState('')
  const [toolCalls, setToolCalls] = useState<ToolCall[]>([])
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)
  const [done, setDone] = useState(false)
  const markdownRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (initialId) {
      setId(initialId)
      run(initialId)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialId])

  async function run(target: string) {
    const trimmed = target.trim()
    if (!isValidId(trimmed)) {
      setError('Enter a valid CVE (CVE-YYYY-NNNN…) or GHSA (GHSA-xxxx-xxxx-xxxx) identifier')
      return
    }
    setMarkdown('')
    setToolCalls([])
    setError('')
    setStatus('starting')
    setDone(false)
    setRunning(true)
    try {
      await streamResearch(trimmed, settings, (ev) => {
        if (ev.event === 'token') setMarkdown((m) => m + ev.data.text)
        else if (ev.event === 'status') setStatus(ev.data.message)
        else if (ev.event === 'tool_call') setToolCalls((t) => [...t, ev.data])
        else if (ev.event === 'result') {
          setMarkdown(ev.data.markdown)
          setDone(true)
        } else if (ev.event === 'error') setError(ev.data.message)
      })
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err))
    } finally {
      setRunning(false)
      setStatus('')
    }
  }

  async function exportPdf() {
    const body = markdownRef.current?.innerHTML ?? ''
    await window.cveworkbench.exportPdf(buildPrintHtml(id.trim(), body), `${id.trim()}.pdf`)
  }

  return (
    <div className="view">
      <div className="row">
        <input
          type="text"
          placeholder="CVE-2024-3094 or GHSA-jfh8-c2jp-5v3q"
          value={id}
          onChange={(e) => setId(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && !running && run(id)}
          style={{ maxWidth: '24rem' }}
        />
        <button className="primary" disabled={running} onClick={() => run(id)}>
          {running ? 'Analyzing…' : 'Analyze'}
        </button>
        {done && <button onClick={exportPdf}>Export PDF</button>}
        {running && status && <span>{status}…</span>}
      </div>
      {error && <p className="error">{error}</p>}
      {toolCalls.length > 0 && (
        <details className="timeline" open={running}>
          <summary>Tool activity ({toolCalls.filter((t) => t.phase === 'end').length} calls)</summary>
          <ul>
            {toolCalls.map((t, i) => (
              <li key={i}>
                {t.phase === 'start'
                  ? `→ ${t.name} ${t.input ?? ''}`
                  : `✓ ${t.name} (${t.duration_ms} ms)`}
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="markdown" ref={markdownRef}>
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>
      </div>
    </div>
  )
}
```

Create a stub `frontend/src/renderer/src/pdf/report.ts` so this compiles (completed in Task 19):

```ts
export function buildPrintHtml(title: string, bodyHtml: string): string {
  return `<h1>${title}</h1>${bodyHtml}`
}
```

- [ ] **Step 2: Wire into App**

Replace `frontend/src/renderer/src/App.tsx` with:

```tsx
import { useEffect, useState } from 'react'
import type { Settings } from './global'
import ResearchView from './views/ResearchView'
import SettingsView from './views/SettingsView'

type Mode = 'research' | 'triage' | 'settings'

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [mode, setMode] = useState<Mode>('research')
  const [researchId, setResearchId] = useState('')

  useEffect(() => {
    window.cveworkbench.getSettings().then(setSettings)
  }, [])

  if (!settings) return null

  const openResearch = (id: string) => {
    setResearchId(id)
    setMode('research')
  }

  return (
    <div className="app">
      <nav>
        {(['research', 'triage', 'settings'] as Mode[]).map((m) => (
          <button key={m} className={mode === m ? 'active' : ''} onClick={() => setMode(m)}>
            {m[0].toUpperCase() + m.slice(1)}
          </button>
        ))}
      </nav>
      {mode === 'research' && <ResearchView settings={settings} initialId={researchId} />}
      {mode === 'triage' && <div>Triage view (Task 18)</div>}
      {mode === 'settings' && (
        <SettingsView
          settings={settings}
          onSave={(s) => {
            setSettings(s)
            window.cveworkbench.setSettings(s)
          }}
        />
      )}
    </div>
  )
}
```

(`openResearch` is intentionally unused until Task 18 wires the triage table to it — if the linter complains, prefix with `void openResearch` is NOT needed; just leave it, Task 18 lands next.)

- [ ] **Step 3: Verify build and typecheck**

Run: `cd frontend && npm run typecheck && npm run build`
Expected: clean.

- [ ] **Step 4: Commit**

```bash
git add frontend
git commit -m "feat: research view with streaming markdown and tool timeline"
```

---

### Task 18: Triage view with results table

**Files:**
- Create: `frontend/src/renderer/src/views/TriageView.tsx`
- Modify: `frontend/src/renderer/src/App.tsx` (replace triage placeholder with `<TriageView settings={settings} onSelect={openResearch} />`)

**Interfaces:**
- Consumes: `streamTriage`, `parseIdList` (Task 15), `openResearch` (Task 17's App wiring).
- Produces: `<TriageView settings onSelect />` — textarea input, validation feedback, results table with color-coded priority; clicking a row calls `onSelect(row.id)` which switches to research mode.

- [ ] **Step 1: Implement the view**

`frontend/src/renderer/src/views/TriageView.tsx`:

```tsx
import { useState } from 'react'
import type { Settings } from '../global'
import { streamTriage } from '../api/client'
import { parseIdList } from '../api/ids'

type Row = {
  id: string
  priority?: string
  vendor?: string
  product?: string
  versions?: string[]
  summary?: string
  desc?: string
  error?: string
}

export default function TriageView({
  settings,
  onSelect
}: {
  settings: Settings
  onSelect: (id: string) => void
}) {
  const [text, setText] = useState('')
  const [invalid, setInvalid] = useState<string[]>([])
  const [rows, setRows] = useState<Row[]>([])
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)

  async function run() {
    const { valid, invalid: bad } = parseIdList(text)
    setInvalid(bad)
    if (valid.length === 0) {
      setError('Paste at least one valid CVE or GHSA identifier, one per line')
      return
    }
    setRows([])
    setError('')
    setStatus('starting')
    setRunning(true)
    try {
      await streamTriage(valid, settings, (ev) => {
        if (ev.event === 'status') setStatus(ev.data.message)
        else if (ev.event === 'tool_call' && ev.data.phase === 'start')
          setStatus(`running ${ev.data.name}`)
        else if (ev.event === 'result') setRows(ev.data.rows)
        else if (ev.event === 'error') setError(ev.data.message)
      })
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err))
    } finally {
      setRunning(false)
      setStatus('')
    }
  }

  return (
    <div className="view">
      <textarea
        placeholder={'CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\nCVE-2024-3094'}
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
      <div className="row">
        <button className="primary" disabled={running} onClick={run}>
          {running ? 'Triaging…' : 'Triage'}
        </button>
        {running && status && <span>{status}…</span>}
      </div>
      {invalid.length > 0 && (
        <p className="error">Ignored invalid lines: {invalid.join(', ')}</p>
      )}
      {error && <p className="error">{error}</p>}
      {rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Priority</th>
              <th>Vendor</th>
              <th>Product</th>
              <th>Versions</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} className="clickable" onClick={() => onSelect(row.id)}>
                <td>{row.id}</td>
                <td>
                  {row.error ? (
                    <span className="error" title={row.error}>invalid</span>
                  ) : (
                    <span className={`priority-${row.priority}`}>{row.priority}</span>
                  )}
                </td>
                <td>{row.vendor}</td>
                <td>{row.product}</td>
                <td>{row.versions?.join(', ')}</td>
                <td>{row.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
```

- [ ] **Step 2: Wire into App**

In `frontend/src/renderer/src/App.tsx`:

```tsx
import TriageView from './views/TriageView'
```

```tsx
      {mode === 'triage' && <TriageView settings={settings} onSelect={openResearch} />}
```

- [ ] **Step 3: Verify build, typecheck, and tests**

Run: `cd frontend && npm run typecheck && npx vitest run && npm run build`
Expected: clean, all tests pass.

- [ ] **Step 4: Commit**

```bash
git add frontend
git commit -m "feat: triage view with prioritized results table"
```

---

### Task 19: PDF export via printToPDF

**Files:**
- Create: `frontend/src/renderer/src/pdf/report.ts` (replace Task 17's stub)
- Modify: `frontend/src/main/index.ts` (implement the `export-pdf` handler)

**Interfaces:**
- Consumes: `window.cveworkbench.exportPdf(html, defaultName)` (Task 14 preload); Research view's rendered markdown HTML (Task 17).
- Produces: full print HTML with embedded CSS; main-process handler that opens a save dialog, renders the HTML in a hidden BrowserWindow, and writes `webContents.printToPDF` output.

- [ ] **Step 1: Implement the print HTML builder**

Replace `frontend/src/renderer/src/pdf/report.ts`:

```ts
const PRINT_CSS = `
  * { box-sizing: border-box; }
  body { font-family: Georgia, 'Times New Roman', serif; color: #111; margin: 2rem; line-height: 1.55; }
  h1, h2, h3, h4 { font-family: system-ui, sans-serif; color: #1a1a2e; page-break-after: avoid; }
  h1 { font-size: 1.6rem; border-bottom: 2px solid #1a1a2e; padding-bottom: 0.3rem; }
  h2 { font-size: 1.25rem; margin-top: 1.5rem; }
  pre, code { font-family: 'Courier New', monospace; font-size: 0.85rem; }
  pre { background: #f5f5f7; padding: 0.75rem; border-radius: 4px; white-space: pre-wrap; page-break-inside: avoid; }
  table { border-collapse: collapse; width: 100%; page-break-inside: avoid; }
  th, td { border: 1px solid #999; padding: 0.35rem 0.5rem; font-size: 0.85rem; text-align: left; }
  th { background: #eee; }
  ul, ol { padding-left: 1.4rem; }
  blockquote { border-left: 3px solid #ccc; margin-left: 0; padding-left: 1rem; color: #444; }
  .meta { color: #666; font-size: 0.8rem; margin-bottom: 1.5rem; }
`

export function buildPrintHtml(title: string, bodyHtml: string): string {
  const generated = new Date().toISOString()
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><title>${title}</title><style>${PRINT_CSS}</style></head>
<body>
<h1>${title} — Vulnerability Analysis</h1>
<p class="meta">Generated by CVE Workbench on ${generated}</p>
${bodyHtml}
</body>
</html>`
}
```

- [ ] **Step 2: Implement the main-process handler**

In `frontend/src/main/index.ts`, add imports and replace the stub `export-pdf` handler:

```ts
import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import { writeFile } from 'node:fs/promises'
```

```ts
ipcMain.handle('export-pdf', async (_event, html: string, defaultName: string) => {
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: defaultName,
    filters: [{ name: 'PDF', extensions: ['pdf'] }]
  })
  if (canceled || !filePath) return { saved: false }
  const win = new BrowserWindow({ show: false })
  try {
    await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html))
    const pdf = await win.webContents.printToPDF({
      printBackground: true,
      margins: { top: 0.5, bottom: 0.5, left: 0.5, right: 0.5 }
    })
    await writeFile(filePath, pdf)
    return { saved: true, filePath }
  } finally {
    win.destroy()
  }
})
```

- [ ] **Step 3: Verify build and typecheck**

Run: `cd frontend && npm run typecheck && npm run build`
Expected: clean. When run interactively (`npm run dev`), completing a research run and clicking Export PDF must produce a formatted PDF at the chosen path.

- [ ] **Step 4: Commit**

```bash
git add frontend
git commit -m "feat: PDF export preserving analysis formatting"
```

---

### Task 20: docker-compose deployment

**Files:**
- Create: `deploy/docker-compose.yml`
- Create: `deploy/.env.example`

**Interfaces:**
- Consumes: Dockerfiles from Tasks 6 and 13 (both expect repo root as build context).
- Produces: `docker compose -f deploy/docker-compose.yml up` bringing up `mcp-server` (:8080) and `agent` (:8000) with a named KEV volume.

- [ ] **Step 1: Write the compose file and env example**

`deploy/docker-compose.yml`:

```yaml
services:
  mcp-server:
    build:
      context: ..
      dockerfile: mcp-server/Dockerfile
    ports:
      - "8080:8080"
    environment:
      NVD_API_TOKEN: ${NVD_API_TOKEN:-}
      KEV_REFRESH_INTERVAL: ${KEV_REFRESH_INTERVAL:-12h}
      KEV_DB_PATH: /data/kev.sqlite
      LOG_LEVEL: ${LOG_LEVEL:-INFO}
    volumes:
      - kev-data:/data
    restart: unless-stopped

  agent:
    build:
      context: ..
      dockerfile: agent/Dockerfile
    ports:
      - "8000:8000"
    depends_on:
      - mcp-server
    environment:
      OPENROUTER_API_TOKEN: ${OPENROUTER_API_TOKEN:?OPENROUTER_API_TOKEN is required}
      TAVILY_API_KEY: ${TAVILY_API_KEY:-}
      LLM_PROVIDER: ${LLM_PROVIDER:-openrouter}
      LLM_MODEL: ${LLM_MODEL:-anthropic/claude-sonnet-4.5}
      MCP_SERVER_URL: http://mcp-server:8080/sse
      AGENT_BEARER_TOKEN: ${AGENT_BEARER_TOKEN:-}
      LOG_LEVEL: ${LOG_LEVEL:-INFO}
    restart: unless-stopped

volumes:
  kev-data:
```

`deploy/.env.example`:

```bash
# Required: OpenRouter API token for LLM access
OPENROUTER_API_TOKEN=

# Optional: Tavily key enables web extract/search in research mode
TAVILY_API_KEY=

# Optional: NVD API key for higher rate limits
NVD_API_TOKEN=

# Optional: pin the agent bearer token (otherwise generated and logged at startup)
AGENT_BEARER_TOKEN=

# Optional overrides
#LLM_PROVIDER=openrouter
#LLM_MODEL=anthropic/claude-sonnet-4.5
#KEV_REFRESH_INTERVAL=12h
#LOG_LEVEL=INFO
```

- [ ] **Step 2: Validate the compose file**

Run: `docker compose -f deploy/docker-compose.yml config --quiet && echo OK` (set `OPENROUTER_API_TOKEN=x` in the environment for validation).
Expected: `OK`. If docker is unavailable, review YAML syntax manually and continue.

- [ ] **Step 3: Commit**

```bash
git add deploy
git commit -m "chore: docker compose deployment with env example"
```

---

### Task 21: Helm chart

**Files:**
- Create: `deploy/helm/cveworkbench/Chart.yaml`
- Create: `deploy/helm/cveworkbench/values.yaml`
- Create: `deploy/helm/cveworkbench/templates/_helpers.tpl`
- Create: `deploy/helm/cveworkbench/templates/secret.yaml`
- Create: `deploy/helm/cveworkbench/templates/mcp-deployment.yaml`
- Create: `deploy/helm/cveworkbench/templates/mcp-service.yaml`
- Create: `deploy/helm/cveworkbench/templates/agent-deployment.yaml`
- Create: `deploy/helm/cveworkbench/templates/agent-service.yaml`

**Interfaces:**
- Consumes: images produced by Tasks 6/13 (pushed to a registry the user configures in values).
- Produces: `helm install cveworkbench deploy/helm/cveworkbench --set secrets.openrouterApiToken=...` deploying both services; agent reachable via the `cveworkbench-agent` Service.

- [ ] **Step 1: Write the chart**

`deploy/helm/cveworkbench/Chart.yaml`:

```yaml
apiVersion: v2
name: cveworkbench
description: Agentic CVE triage and research backend (MCP server + agent orchestrator)
type: application
version: 0.1.0
appVersion: "0.1.0"
```

`deploy/helm/cveworkbench/values.yaml`:

```yaml
mcpServer:
  image:
    repository: cveworkbench-mcp
    tag: latest
    pullPolicy: IfNotPresent
  replicas: 1
  service:
    type: ClusterIP
    port: 8080
  kevRefreshInterval: 12h
  # Set persistence.enabled to keep the KEV cache across pod restarts.
  persistence:
    enabled: false
    size: 1Gi
    storageClassName: ""
  resources: {}

agent:
  image:
    repository: cveworkbench-agent
    tag: latest
    pullPolicy: IfNotPresent
  replicas: 1
  service:
    type: ClusterIP
    port: 8000
  llmProvider: openrouter
  llmModel: anthropic/claude-sonnet-4.5
  resources: {}

logLevel: INFO

# Provide token values here, or set existingSecret to use a pre-created Secret
# containing keys: OPENROUTER_API_TOKEN, TAVILY_API_KEY, NVD_API_TOKEN, AGENT_BEARER_TOKEN.
secrets:
  existingSecret: ""
  openrouterApiToken: ""
  tavilyApiKey: ""
  nvdApiToken: ""
  agentBearerToken: ""
```

`deploy/helm/cveworkbench/templates/_helpers.tpl`:

```yaml
{{- define "cveworkbench.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- .Release.Name }}-secrets
{{- end -}}
{{- end -}}

{{- define "cveworkbench.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
```

`deploy/helm/cveworkbench/templates/secret.yaml`:

```yaml
{{- if not .Values.secrets.existingSecret }}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .Release.Name }}-secrets
  labels:
    {{- include "cveworkbench.labels" . | nindent 4 }}
type: Opaque
stringData:
  OPENROUTER_API_TOKEN: {{ .Values.secrets.openrouterApiToken | quote }}
  TAVILY_API_KEY: {{ .Values.secrets.tavilyApiKey | quote }}
  NVD_API_TOKEN: {{ .Values.secrets.nvdApiToken | quote }}
  AGENT_BEARER_TOKEN: {{ .Values.secrets.agentBearerToken | quote }}
{{- end }}
```

`deploy/helm/cveworkbench/templates/mcp-deployment.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-mcp-server
  labels:
    app.kubernetes.io/name: mcp-server
    {{- include "cveworkbench.labels" . | nindent 4 }}
spec:
  replicas: {{ .Values.mcpServer.replicas }}
  selector:
    matchLabels:
      app.kubernetes.io/name: mcp-server
      app.kubernetes.io/instance: {{ .Release.Name }}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: mcp-server
        app.kubernetes.io/instance: {{ .Release.Name }}
    spec:
      containers:
        - name: mcp-server
          image: "{{ .Values.mcpServer.image.repository }}:{{ .Values.mcpServer.image.tag }}"
          imagePullPolicy: {{ .Values.mcpServer.image.pullPolicy }}
          ports:
            - containerPort: 8080
          env:
            - name: KEV_REFRESH_INTERVAL
              value: {{ .Values.mcpServer.kevRefreshInterval | quote }}
            - name: KEV_DB_PATH
              value: /data/kev.sqlite
            - name: LOG_LEVEL
              value: {{ .Values.logLevel | quote }}
            - name: NVD_API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: {{ include "cveworkbench.secretName" . }}
                  key: NVD_API_TOKEN
                  optional: true
          volumeMounts:
            - name: kev-data
              mountPath: /data
          resources:
            {{- toYaml .Values.mcpServer.resources | nindent 12 }}
      volumes:
        - name: kev-data
          {{- if .Values.mcpServer.persistence.enabled }}
          persistentVolumeClaim:
            claimName: {{ .Release.Name }}-kev-data
          {{- else }}
          emptyDir: {}
          {{- end }}
{{- if .Values.mcpServer.persistence.enabled }}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {{ .Release.Name }}-kev-data
spec:
  accessModes: ["ReadWriteOnce"]
  {{- if .Values.mcpServer.persistence.storageClassName }}
  storageClassName: {{ .Values.mcpServer.persistence.storageClassName }}
  {{- end }}
  resources:
    requests:
      storage: {{ .Values.mcpServer.persistence.size }}
{{- end }}
```

`deploy/helm/cveworkbench/templates/mcp-service.yaml`:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}-mcp-server
  labels:
    {{- include "cveworkbench.labels" . | nindent 4 }}
spec:
  type: {{ .Values.mcpServer.service.type }}
  selector:
    app.kubernetes.io/name: mcp-server
    app.kubernetes.io/instance: {{ .Release.Name }}
  ports:
    - port: {{ .Values.mcpServer.service.port }}
      targetPort: 8080
```

`deploy/helm/cveworkbench/templates/agent-deployment.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-agent
  labels:
    app.kubernetes.io/name: agent
    {{- include "cveworkbench.labels" . | nindent 4 }}
spec:
  replicas: {{ .Values.agent.replicas }}
  selector:
    matchLabels:
      app.kubernetes.io/name: agent
      app.kubernetes.io/instance: {{ .Release.Name }}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: agent
        app.kubernetes.io/instance: {{ .Release.Name }}
    spec:
      containers:
        - name: agent
          image: "{{ .Values.agent.image.repository }}:{{ .Values.agent.image.tag }}"
          imagePullPolicy: {{ .Values.agent.image.pullPolicy }}
          ports:
            - containerPort: 8000
          env:
            - name: MCP_SERVER_URL
              value: "http://{{ .Release.Name }}-mcp-server:{{ .Values.mcpServer.service.port }}/sse"
            - name: LLM_PROVIDER
              value: {{ .Values.agent.llmProvider | quote }}
            - name: LLM_MODEL
              value: {{ .Values.agent.llmModel | quote }}
            - name: LOG_LEVEL
              value: {{ .Values.logLevel | quote }}
            - name: OPENROUTER_API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: {{ include "cveworkbench.secretName" . }}
                  key: OPENROUTER_API_TOKEN
            - name: TAVILY_API_KEY
              valueFrom:
                secretKeyRef:
                  name: {{ include "cveworkbench.secretName" . }}
                  key: TAVILY_API_KEY
                  optional: true
            - name: AGENT_BEARER_TOKEN
              valueFrom:
                secretKeyRef:
                  name: {{ include "cveworkbench.secretName" . }}
                  key: AGENT_BEARER_TOKEN
                  optional: true
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8000
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8000
          resources:
            {{- toYaml .Values.agent.resources | nindent 12 }}
```

`deploy/helm/cveworkbench/templates/agent-service.yaml`:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}-agent
  labels:
    {{- include "cveworkbench.labels" . | nindent 4 }}
spec:
  type: {{ .Values.agent.service.type }}
  selector:
    app.kubernetes.io/name: agent
    app.kubernetes.io/instance: {{ .Release.Name }}
  ports:
    - port: {{ .Values.agent.service.port }}
      targetPort: 8000
```

- [ ] **Step 2: Lint the chart**

Run: `helm lint deploy/helm/cveworkbench`
Expected: `1 chart(s) linted, 0 chart(s) failed`. If helm is unavailable, run `helm template` via docker (`docker run --rm -v "$PWD/deploy/helm:/h" alpine/helm template /h/cveworkbench`) or review manually and continue.

- [ ] **Step 3: Commit**

```bash
git add deploy/helm
git commit -m "chore: Helm chart for mcp-server and agent"
```

---

### Task 22: README and final verification

**Files:**
- Create: `README.md`

**Interfaces:**
- Consumes: everything.
- Produces: top-level README covering architecture, configuration (all env vars), running locally (uv / npm), docker compose, Helm, and the bearer-token flow.

- [ ] **Step 1: Write the README**

`README.md` must cover, in this order (write real prose, not placeholders):

1. **What it is** — one paragraph: agentic CVE triage/research app; research mode (single CVE/GHSA deep analysis) and triage mode (paste a list, get a prioritized table).
2. **Architecture** — the three components and ports, with the diagram:

```
Electron UI  ──HTTP+SSE (bearer)──▶  agent :8000  ──MCP/SSE──▶  mcp-server :8080  ──▶  NVD / GHSA / OSV / EPSS / KEV
                                        │
                                        └──▶ OpenRouter (LLM) + Tavily (research mode)
```

3. **Configuration** — a table of every env var from the Global Constraints section with default and purpose.
4. **Local development** — `cd mcp-server && uv sync && uv run pytest`, same for `agent/`; `cd frontend && npm install && npm run dev`; starting the backends locally (`KEV_DB_PATH=/tmp/kev.sqlite uv run python -m vulnmcp.server`, `PROMPTS_DIR=../prompts MCP_SERVER_URL=http://localhost:8080/sse uv run python -m cveagent.app`).
5. **Docker compose** — `cp deploy/.env.example deploy/.env`, fill tokens, `docker compose -f deploy/docker-compose.yml up --build`; note the agent logs the bearer token at startup and it must be pasted into the Electron app's Settings.
6. **Helm** — install command with `--set secrets.openrouterApiToken=...`, or `existingSecret`.
7. **PDF export** — one line: research analyses export via the Export PDF button.

- [ ] **Step 2: Run all test suites one final time**

```bash
cd mcp-server && uv run pytest && cd ../agent && uv run pytest && cd ../frontend && npx vitest run && npm run typecheck && npm run build
```

Expected: everything passes.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: README with setup, configuration, and deployment"
```

---

## Post-plan notes for the executor

- **Library API drift:** `langchain-mcp-adapters` (`MultiServerMCPClient`), `langgraph.prebuilt.create_react_agent`, `langchain_tavily` (`TavilyExtract`/`TavilySearch`), and FastMCP (`mcp.settings`, `lifespan=`, `mcp.run(transport="sse")`) evolve quickly. If an import or signature in this plan doesn't match the installed version, check the installed package's actual API (`uv run python -c "import ...; help(...)"`) and adapt — the *event contract* (`status|token|tool_call|result|error`) and env var names are the fixed requirements, not the exact library call shapes.
- **Live end-to-end check (optional, needs real tokens):** start both backends locally, run the Electron app, research `CVE-2021-44228`, and triage a 3-id list. This is the acceptance test for the whole system.





