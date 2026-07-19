"""Parse and validate the triage agent's JSON output."""
import json
import re
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator


class TriageParseError(Exception):
    """No JSON list could be extracted from the model output."""


class TriageRow(BaseModel):
    id: str
    priority: Literal["P0", "P1", "P2", "IGNORE"]
    vendor: str = ""
    product: str = ""
    versions: list[str] = Field(default_factory=list)
    summary: str = ""
    desc: str = ""
    reason: str = ""

    @field_validator("priority", mode="before")
    @classmethod
    def _normalize_priority(cls, value):
        text = str(value).strip().upper()
        return "IGNORE" if text in ("IGNORED", "IGN") else text


_FENCE_RE = re.compile(r"```(?:json)?\s*\n?(.*?)```", re.DOTALL)


def _decode_list_at_brackets(text: str) -> list | None:
    """Try json.JSONDecoder().raw_decode at each '[' in text, returning the
    first value that decodes successfully and is a list. Trailing prose
    after the JSON is tolerated by raw_decode; leading prose containing
    brackets is tolerated by trying every '[' position in turn.
    """
    decoder = json.JSONDecoder()
    idx = text.find("[")
    while idx != -1:
        try:
            data, _ = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            idx = text.find("[", idx + 1)
            continue
        if isinstance(data, list):
            return data
        idx = text.find("[", idx + 1)
    return None


def _extract_json_list(text: str) -> list:
    for match in _FENCE_RE.finditer(text):
        data = _decode_list_at_brackets(match.group(1))
        if data is not None:
            return data
    data = _decode_list_at_brackets(text)
    if data is not None:
        return data
    raise TriageParseError("no JSON list found in model output")


_PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "IGNORE": 3}
_CVE_ID_RE = re.compile(r"CVE-(\d{4})-(\d+)", re.IGNORECASE)


def _sort_key(row: dict) -> tuple:
    # Error rows have no priority and sort after IGNORE; CVE ids sort by
    # (year, number) so CVE-2024-9999 precedes CVE-2024-10000.
    priority = _PRIORITY_ORDER.get(row.get("priority"), len(_PRIORITY_ORDER))
    row_id = str(row.get("id", ""))
    match = _CVE_ID_RE.fullmatch(row_id.strip())
    if match:
        return (priority, 0, int(match.group(1)), int(match.group(2)), "")
    return (priority, 1, 0, 0, row_id.upper())


def parse_triage_output(text: str) -> list[dict]:
    rows: list[dict] = []
    for item in _extract_json_list(text):
        try:
            rows.append(TriageRow.model_validate(item).model_dump())
        except ValidationError as exc:
            row_id = item.get("id", "?") if isinstance(item, dict) else "?"
            rows.append({"id": str(row_id), "error": str(exc)})
    return sorted(rows, key=_sort_key)
