from cveagent.config import key_format_warnings


def test_no_warnings_for_wellformed_keys(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "sk-or-v1-abc123")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dev-abc123")
    assert key_format_warnings() == []


def test_no_warnings_when_keys_unset(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_TOKEN", raising=False)
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    assert key_format_warnings() == []


def test_warns_on_malformed_openrouter(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "totally-wrong")
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    warnings = key_format_warnings()
    assert len(warnings) == 1
    assert "OPENROUTER_API_TOKEN" in warnings[0]


def test_warns_on_malformed_tavily(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_TOKEN", raising=False)
    monkeypatch.setenv("TAVILY_API_KEY", "sk-wrong-provider")
    warnings = key_format_warnings()
    assert len(warnings) == 1
    assert "TAVILY_API_KEY" in warnings[0]


def test_warns_on_both(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "nope")
    monkeypatch.setenv("TAVILY_API_KEY", "nope")
    assert len(key_format_warnings()) == 2
