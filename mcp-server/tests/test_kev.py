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
