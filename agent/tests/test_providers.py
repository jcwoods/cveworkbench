import pytest
from langchain_core.language_models.chat_models import BaseChatModel

from cveagent.providers import get_provider
from cveagent.providers.base import ProviderConfigError


def test_openrouter_requires_token(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_TOKEN", raising=False)
    with pytest.raises(ProviderConfigError, match="OPENROUTER_API_TOKEN"):
        get_provider("openrouter")


def test_openrouter_builds_chat_model(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    monkeypatch.setenv("LLM_MODEL", "anthropic/claude-sonnet-4.5")
    model = get_provider("openrouter").get_chat_model()
    assert isinstance(model, BaseChatModel)
    assert model.model_name == "anthropic/claude-sonnet-4.5"


def test_provider_selected_from_env(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    assert get_provider().name == "openrouter"


def test_unknown_provider_rejected():
    with pytest.raises(ProviderConfigError, match="unknown"):
        get_provider("does-not-exist")


def test_openrouter_model_override(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    monkeypatch.setenv("LLM_MODEL", "anthropic/claude-sonnet-4.5")
    provider = get_provider("openrouter")
    assert provider.get_chat_model("deepseek/deepseek-r1").model_name == "deepseek/deepseek-r1"
    assert provider.get_chat_model().model_name == "anthropic/claude-sonnet-4.5"


def test_openrouter_requires_tool_capable_provider(monkeypatch):
    """The agent is tool-driven: OpenRouter must only route to upstream providers
    that support function calling. Otherwise a model like deepseek/deepseek-r1 can
    land on a non-tools provider that leaks raw tool-call tokens as text (or errors),
    and the run terminates with no analysis."""
    monkeypatch.setenv("OPENROUTER_API_TOKEN", "or-test-token")
    model = get_provider("openrouter").get_chat_model("deepseek/deepseek-r1")
    assert model.extra_body == {"provider": {"require_parameters": True}}
