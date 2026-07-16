"""Parse and validate the triage agent's JSON output."""
import json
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

    @field_validator("priority", mode="before")
    @classmethod
    def _normalize_priority(cls, value):
        text = str(value).strip().upper()
        return "IGNORE" if text == "IGNORED" else text


def _extract_json_list(text: str) -> list:
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end <= start:
        raise TriageParseError("no JSON list found in model output")
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise TriageParseError(f"JSON parse failed: {exc}") from exc
    if not isinstance(data, list):
        raise TriageParseError("top-level JSON value is not a list")
    return data


def parse_triage_output(text: str) -> list[dict]:
    rows: list[dict] = []
    for item in _extract_json_list(text):
        try:
            rows.append(TriageRow.model_validate(item).model_dump())
        except ValidationError as exc:
            row_id = item.get("id", "?") if isinstance(item, dict) else "?"
            rows.append({"id": str(row_id), "error": str(exc)})
    return rows
