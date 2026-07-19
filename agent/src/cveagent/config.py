"""Startup format checks for API keys.

Format-only and warn-only: these catch truncated or wrong-provider keys (the
common misconfiguration, e.g. a copy-paste that drops characters) at startup,
so a broken key is visible in the logs instead of silently degrading requests.
They do not prove a key is accepted — a well-formed but revoked key still only
surfaces on use. Auth itself happens on the first real call.
"""
import logging
import os
import re

log = logging.getLogger("cveagent.config")

# OpenRouter keys look like "sk-or-v1-<hex>"; Tavily keys like "tvly-<...>".
_OPENROUTER_RE = re.compile(r"^sk-or-")
_TAVILY_RE = re.compile(r"^tvly-")


def key_format_warnings() -> list[str]:
    """Return a warning per env key that is set but does not match its provider's
    format. Unset keys are not flagged (they are handled elsewhere)."""
    warnings: list[str] = []
    openrouter = os.environ.get("OPENROUTER_API_TOKEN", "")
    if openrouter and not _OPENROUTER_RE.match(openrouter):
        warnings.append(
            "OPENROUTER_API_TOKEN does not look like an OpenRouter key "
            "(expected to start with 'sk-or-'); OpenRouter will reject it"
        )
    tavily = os.environ.get("TAVILY_API_KEY", "")
    if tavily and not _TAVILY_RE.match(tavily):
        warnings.append(
            "TAVILY_API_KEY does not look like a Tavily key "
            "(expected to start with 'tvly-'); web search/extract will fail"
        )
    return warnings


def log_key_format_warnings() -> None:
    for warning in key_format_warnings():
        log.warning(warning)
