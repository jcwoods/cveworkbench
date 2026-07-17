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


async def test_model_field_forwarded(monkeypatch):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "test-token")
    auth.init_token()
    captured = {}

    async def capture_run_agent(mode, user_input, **kwargs):
        captured.update(kwargs)
        yield {"event": "result", "data": {"markdown": "# ok"}}

    monkeypatch.setattr(app_module, "run_agent", capture_run_agent)
    transport = ASGITransport(app=app_module.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        async with client.stream(
            "POST",
            "/api/research",
            json={"id": "CVE-2024-3094", "model": "google/gemini-pro-1.5"},
            headers={"Authorization": "Bearer test-token"},
        ) as resp:
            async for _ in resp.aiter_text():
                pass
    assert captured["model_name"] == "google/gemini-pro-1.5"
