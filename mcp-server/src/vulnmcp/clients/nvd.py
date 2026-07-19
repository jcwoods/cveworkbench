"""NIST NVD 2.0 API client. Sends the apiKey header when NVD_API_TOKEN is set."""
import os
import re

from ..http import fetch_json

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD API keys are UUIDs (8-4-4-4-12 hex).
_TOKEN_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _headers() -> dict:
    token = os.environ.get("NVD_API_TOKEN")
    return {"apiKey": token} if token else {}


def token_format_warning() -> str | None:
    """Warn if NVD_API_TOKEN is set but is not UUID-shaped. NVD answers requests
    bearing a malformed key with HTTP 404, so every CVE lookup silently becomes
    'not found' (indistinguishable from a genuine miss). Returns the warning
    text, or None when the token is unset or well-formed."""
    token = os.environ.get("NVD_API_TOKEN", "")
    if token and not _TOKEN_RE.match(token):
        return (
            "NVD_API_TOKEN is set but is not a 36-character UUID; NVD rejects "
            "malformed keys with HTTP 404, making every CVE lookup return "
            "'not found'. Re-copy the key, or unset it to run keyless."
        )
    return None


def normalize(cve: dict) -> dict:
    metrics = cve.get("metrics", {})
    cvss = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            entry = metrics[key][0]
            data = entry["cvssData"]
            cvss = {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "vector": data.get("vectorString"),
                "severity": data.get("baseSeverity") or entry.get("baseSeverity"),
            }
            break
    description = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    cpes = [
        match["criteria"]
        for config in cve.get("configurations", [])
        for node in config.get("nodes", [])
        for match in node.get("cpeMatch", [])
    ]
    cwes = [
        d["value"]
        for weakness in cve.get("weaknesses", [])
        for d in weakness.get("description", [])
        if d.get("lang") == "en"
    ]
    return {
        "id": cve["id"],
        "source": "nvd",
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "description": description,
        "cvss": cvss,
        "cwes": cwes,
        "cpes": cpes,
        "references": [r["url"] for r in cve.get("references", [])],
    }


async def get_cve(client, cve_id: str) -> dict | None:
    data = await fetch_json(client, NVD_API, params={"cveId": cve_id}, headers=_headers())
    vulns = data.get("vulnerabilities", [])
    return normalize(vulns[0]["cve"]) if vulns else None


async def search(client, start_date: str, end_date: str, date_type: str = "published") -> list[dict]:
    prefix = "pub" if date_type == "published" else "lastMod"
    params = {
        f"{prefix}StartDate": f"{start_date}T00:00:00.000",
        f"{prefix}EndDate": f"{end_date}T23:59:59.999",
    }
    data = await fetch_json(client, NVD_API, params=params, headers=_headers())
    return [normalize(v["cve"]) for v in data.get("vulnerabilities", [])]
