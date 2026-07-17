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
