"""OpenRouter provider: OpenAI-compatible chat completions at openrouter.ai."""
import os

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_openai import ChatOpenAI

from .base import LLMProvider, ProviderConfigError, register

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


@register
class OpenRouterProvider(LLMProvider):
    name = "openrouter"

    def __init__(self) -> None:
        self.api_key = os.environ.get("OPENROUTER_API_TOKEN")
        if not self.api_key:
            raise ProviderConfigError("OPENROUTER_API_TOKEN environment variable is not set")
        self.model = os.environ.get("LLM_MODEL", "anthropic/claude-sonnet-4.5")

    def get_chat_model(self, model: str | None = None) -> BaseChatModel:
        return ChatOpenAI(
            base_url=OPENROUTER_BASE_URL,
            api_key=self.api_key,
            model=model or self.model,
            temperature=0,
            streaming=True,
        )
