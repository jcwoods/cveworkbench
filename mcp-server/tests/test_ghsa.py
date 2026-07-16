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
