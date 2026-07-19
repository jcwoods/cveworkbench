import httpx
import respx

from vulnmcp.clients.nvd import NVD_API, get_cve, search, token_format_warning


def test_token_warning_none_when_unset(monkeypatch):
    monkeypatch.delenv("NVD_API_TOKEN", raising=False)
    assert token_format_warning() is None


def test_token_warning_none_when_uuid(monkeypatch):
    monkeypatch.setenv("NVD_API_TOKEN", "89f5fc48-1a2b-4c3d-9e8f-0a1b2c3d4e5f")
    assert token_format_warning() is None


def test_token_warning_when_malformed(monkeypatch):
    # 35 chars (one short of a UUID) — the real-world truncation case.
    monkeypatch.setenv("NVD_API_TOKEN", "89f5fc48-1a2b-4c3d-9e8f-0a1b2c3d4e5")
    warning = token_format_warning()
    assert warning is not None and "NVD_API_TOKEN" in warning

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
