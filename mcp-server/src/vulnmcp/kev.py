"""Local CISA KEV catalog cache backed by SQLite (indexed lookups by CVE id)."""
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .http import fetch_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_interval(text: str) -> int:
    """'2h' -> 7200. Supports s/m/h/d suffixes; a bare number is seconds."""
    m = re.fullmatch(r"(\d+)([smhd]?)", text.strip().lower())
    if not m:
        raise ValueError(f"invalid interval: {text!r}")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


class KevCache:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as con, con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS kev_entries"
                " (cve_id TEXT NOT NULL, entry_json TEXT NOT NULL)"
            )
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_kev_entries_cve_id"
                " ON kev_entries (cve_id)"
            )
            con.execute(
                "CREATE TABLE IF NOT EXISTS kev_meta"
                " (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        return con

    def load_catalog(self, catalog: dict) -> int:
        entries = catalog.get("vulnerabilities", [])
        # One transaction: lookups never observe a partially loaded catalog.
        with closing(self._connect()) as con, con:
            con.execute("DELETE FROM kev_entries")
            con.executemany(
                "INSERT INTO kev_entries (cve_id, entry_json) VALUES (?, ?)",
                [(e["cveID"], json.dumps(e)) for e in entries],
            )
            con.executemany(
                "INSERT INTO kev_meta (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [
                    ("catalog_version", str(catalog.get("catalogVersion", ""))),
                    ("date_released", str(catalog.get("dateReleased", ""))),
                    ("refreshed_at", str(time.time())),
                ],
            )
        return len(entries)

    async def refresh(self, client) -> int:
        return self.load_catalog(await fetch_json(client, KEV_URL))

    def _meta(self) -> dict:
        with closing(self._connect()) as con:
            return {r["key"]: r["value"] for r in con.execute("SELECT key, value FROM kev_meta")}

    def age_seconds(self) -> float | None:
        refreshed = self._meta().get("refreshed_at")
        return time.time() - float(refreshed) if refreshed else None

    def lookup(self, cve_id: str) -> dict:
        with closing(self._connect()) as con:
            row = con.execute(
                "SELECT entry_json FROM kev_entries WHERE cve_id = ?", (cve_id.upper(),)
            ).fetchone()
        base = {"cve_id": cve_id.upper(), "cache_age_seconds": self.age_seconds()}
        if row is None:
            return {**base, "listed": False}
        return {**base, "listed": True, "entry": json.loads(row["entry_json"])}

    def summary(self) -> dict:
        with closing(self._connect()) as con:
            count = con.execute("SELECT COUNT(*) AS n FROM kev_entries").fetchone()["n"]
        meta = self._meta()
        return {
            "entry_count": count,
            "catalog_version": meta.get("catalog_version"),
            "date_released": meta.get("date_released"),
            "cache_age_seconds": self.age_seconds(),
        }
