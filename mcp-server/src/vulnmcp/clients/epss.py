"""FIRST.org EPSS API client."""
from ..http import fetch_json

EPSS_API = "https://api.first.org/data/v1/epss"


async def get_scores(client, cve_ids: list[str]) -> list[dict]:
    data = await fetch_json(client, EPSS_API, params={"cve": ",".join(cve_ids)})
    return [
        {
            "id": row["cve"],
            "epss": float(row["epss"]),
            "percentile": float(row["percentile"]),
            "date": row.get("date"),
        }
        for row in data.get("data", [])
    ]
