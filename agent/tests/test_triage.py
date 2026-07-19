import pytest

from cveagent.triage import TriageParseError, parse_triage_output

GOOD_OUTPUT = """Here is the triage result:
```json
[
  {"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
   "product": "log4j-core", "versions": ["<2.3.1"],
   "summary": "Log4Shell RCE", "desc": "JNDI lookup allows RCE.", "reason": "KEV-listed with high EPSS."},
  {"id": "CVE-2024-0001", "priority": "IGNORED", "vendor": "vendorco",
   "product": "appliance", "versions": [], "summary": "Appliance bug", "desc": "Hardware only."}
]
```"""


def test_parses_and_normalizes_rows():
    rows = parse_triage_output(GOOD_OUTPUT)
    assert rows[0]["id"] == "CVE-2021-44228"
    assert rows[0]["priority"] == "P0"
    assert rows[1]["priority"] == "IGNORE"  # IGNORED normalized


def test_ign_normalized_to_ignore():
    # The triage prompt tells the model to answer "IGN"; it must validate.
    rows = parse_triage_output('[{"id": "CVE-2024-3094", "priority": "IGN"}]')
    assert rows[0]["priority"] == "IGNORE"
    assert "error" not in rows[0]


def test_reason_passthrough_and_default():
    rows = parse_triage_output(GOOD_OUTPUT)
    assert rows[0]["reason"] == "KEV-listed with high EPSS."
    assert rows[1]["reason"] == ""  # absent -> default, never a validation failure


def test_invalid_row_flagged_not_dropped():
    text = '[{"id": "CVE-2020-1", "priority": "P9"}, {"id": "CVE-2020-2", "priority": "P1"}]'
    rows = parse_triage_output(text)
    assert len(rows) == 2
    assert rows[0]["priority"] == "P1"
    assert "error" in rows[1]  # invalid row kept, sorted after prioritized rows
    assert rows[1]["id"] == "CVE-2020-1"


def test_unparseable_output_raises():
    with pytest.raises(TriageParseError):
        parse_triage_output("I could not triage anything, sorry.")


def test_brackets_in_leading_prose_tolerated():
    text = 'Affected range [1.0.0, 2.0.0) noted.\n[{"id": "CVE-2020-1", "priority": "P1"}]'
    rows = parse_triage_output(text)
    assert rows == [
        {"id": "CVE-2020-1", "priority": "P1", "vendor": "", "product": "",
         "versions": [], "summary": "", "desc": "", "reason": ""}
    ]


def test_brackets_in_trailing_prose_tolerated():
    text = '[{"id": "CVE-2020-2", "priority": "P2"}]\nSee [ref] for details.'
    rows = parse_triage_output(text)
    assert rows[0]["id"] == "CVE-2020-2"


def test_fenced_block_preferred_over_prose_brackets():
    text = 'Notes [a] and [b].\n```json\n[{"id": "CVE-2020-3", "priority": "P0"}]\n```\nMore [notes].'
    rows = parse_triage_output(text)
    assert rows[0]["id"] == "CVE-2020-3"


def test_rows_sorted_by_priority_then_id():
    text = """[
      {"id": "CVE-2024-2", "priority": "IGNORE"},
      {"id": "CVE-2020-5", "priority": "P2"},
      {"id": "CVE-2024-9", "priority": "P0"},
      {"id": "CVE-2021-3", "priority": "P1"},
      {"id": "CVE-2021-1", "priority": "P0"}
    ]"""
    rows = parse_triage_output(text)
    assert [(r["priority"], r["id"]) for r in rows] == [
        ("P0", "CVE-2021-1"),
        ("P0", "CVE-2024-9"),
        ("P1", "CVE-2021-3"),
        ("P2", "CVE-2020-5"),
        ("IGNORE", "CVE-2024-2"),
    ]


def test_id_sort_is_numeric_not_lexicographic():
    text = """[
      {"id": "CVE-2024-10000", "priority": "P1"},
      {"id": "CVE-2024-9999", "priority": "P1"}
    ]"""
    rows = parse_triage_output(text)
    assert [r["id"] for r in rows] == ["CVE-2024-9999", "CVE-2024-10000"]


def test_error_rows_sort_last():
    text = """[
      {"id": "CVE-2020-1", "priority": "P9"},
      {"id": "CVE-2024-2", "priority": "IGNORE"},
      {"id": "CVE-2021-1", "priority": "P0"}
    ]"""
    rows = parse_triage_output(text)
    assert [r["id"] for r in rows] == ["CVE-2021-1", "CVE-2024-2", "CVE-2020-1"]
    assert "error" in rows[-1]
