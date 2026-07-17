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


def test_reason_passthrough_and_default():
    rows = parse_triage_output(GOOD_OUTPUT)
    assert rows[0]["reason"] == "KEV-listed with high EPSS."
    assert rows[1]["reason"] == ""  # absent -> default, never a validation failure


def test_invalid_row_flagged_not_dropped():
    text = '[{"id": "CVE-2020-1", "priority": "P9"}, {"id": "CVE-2020-2", "priority": "P1"}]'
    rows = parse_triage_output(text)
    assert len(rows) == 2
    assert "error" in rows[0]
    assert rows[0]["id"] == "CVE-2020-1"
    assert rows[1]["priority"] == "P1"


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
