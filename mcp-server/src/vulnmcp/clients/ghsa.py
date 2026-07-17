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
