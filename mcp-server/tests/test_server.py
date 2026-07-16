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


@respx.mock
async def test_get_vulnerability_survives_malformed_primary(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    # NVD returns 200 with a payload that breaks normalization
    respx.get(NVD_API).mock(
        return_value=httpx.Response(200, json={"vulnerabilities": [{"cve": {"noid": True}}]})
    )
    respx.get(f"{OSV_API}/vulns/CVE-2020-9999").mock(
        return_value=httpx.Response(200, json={"id": "CVE-2020-9999", "details": "fallback"})
    )
    async with httpx.AsyncClient() as client:
        server.configure(client, KevCache(tmp_path / "kev.sqlite"))
        result = await server._get_vulnerability("CVE-2020-9999")
    assert result["source"] == "osv"


async def test_kev_refresh_loop_survives_malformed_catalog(tmp_path, monkeypatch, caplog):
    import asyncio
    import logging

    class BrokenClient:
        async def get(self, *a, **k):
            raise KeyError("cveID")

    server.configure(BrokenClient(), KevCache(tmp_path / "kev.sqlite"))
    with caplog.at_level(logging.WARNING):
        task = asyncio.create_task(server._kev_refresh_loop(3600))
        await asyncio.sleep(0.05)
        alive = not task.done()
        task.cancel()
    assert alive, "refresh loop must survive non-UpstreamError failures"
    assert any("KEV refresh failed" in r.getMessage() for r in caplog.records)
