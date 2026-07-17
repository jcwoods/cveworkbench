"""LLM provider scaffolding: subclass LLMProvider + @register to add a backend."""
import os
from abc import ABC, abstractmethod

from langchain_core.language_models.chat_models import BaseChatModel


class ProviderConfigError(Exception):
    """Provider is missing required configuration (e.g. credentials)."""


class LLMProvider(ABC):
    name: str

    @abstractmethod
    def get_chat_model(self, model: str | None = None) -> BaseChatModel: ...


_REGISTRY: dict[str, type[LLMProvider]] = {}


def register(cls: type[LLMProvider]) -> type[LLMProvider]:
    _REGISTRY[cls.name] = cls
    return cls


def get_provider(name: str | None = None) -> LLMProvider:
    name = name or os.environ.get("LLM_PROVIDER", "openrouter")
    if name not in _REGISTRY:
        raise ProviderConfigError(
            f"unknown LLM provider {name!r}; available: {sorted(_REGISTRY)}"
        )
    return _REGISTRY[name]()
