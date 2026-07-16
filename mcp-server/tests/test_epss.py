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
