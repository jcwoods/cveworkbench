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
