import pytest

from cveagent.triage import TriageParseError, parse_triage_output

GOOD_OUTPUT = """Here is the triage result:
```json
[
  {"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
   "product": "log4j-core", "versions": ["<2.3.1"],
   "summary": "Log4Shell RCE", "desc": "JNDI lookup allows RCE."},
  {"id": "CVE-2024-0001", "priority": "IGNORED", "vendor": "vendorco",
   "product": "appliance", "versions": [], "summary": "Appliance bug", "desc": "Hardware only."}
]
```"""


def test_parses_and_normalizes_rows():
    rows = parse_triage_output(GOOD_OUTPUT)
    assert rows[0]["id"] == "CVE-2021-44228"
    assert rows[0]["priority"] == "P0"
    assert rows[1]["priority"] == "IGNORE"  # IGNORED normalized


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
