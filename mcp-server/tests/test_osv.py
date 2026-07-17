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
