"""Logging setup and a LangChain callback handler that traces LLM/tool calls."""
import logging
import os
import time
from uuid import UUID

from langchain_core.callbacks import AsyncCallbackHandler

log = logging.getLogger("cveagent.trace")


def setup_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


class TraceCallbackHandler(AsyncCallbackHandler):
    """Logs every LLM and tool call with timings; DEBUG adds full payloads."""

    def __init__(self) -> None:
        self._starts: dict[UUID, float] = {}

    def _elapsed_ms(self, run_id: UUID) -> float:
        return (time.perf_counter() - self._starts.pop(run_id, time.perf_counter())) * 1000

    async def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs):
        self._starts[run_id] = time.perf_counter()
        log.info("llm call start run_id=%s", run_id)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("llm input run_id=%s messages=%r", run_id, messages)

    async def on_llm_end(self, response, *, run_id, **kwargs):
        usage = (response.llm_output or {}).get("token_usage")
        log.info(
            "llm call end run_id=%s duration_ms=%.1f usage=%s",
            run_id, self._elapsed_ms(run_id), usage,
        )
        if log.isEnabledFor(logging.DEBUG):
            log.debug("llm output run_id=%s response=%r", run_id, response)

    async def on_llm_error(self, error, *, run_id, **kwargs):
        log.info(
            "llm call failed run_id=%s duration_ms=%.1f error=%r",
            run_id, self._elapsed_ms(run_id), error,
        )

    async def on_tool_start(self, serialized, input_str, *, run_id, **kwargs):
        self._starts[run_id] = time.perf_counter()
        log.info("tool start name=%s run_id=%s", (serialized or {}).get("name"), run_id)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("tool input run_id=%s input=%s", run_id, input_str)

    async def on_tool_end(self, output, *, run_id, **kwargs):
        log.info("tool end run_id=%s duration_ms=%.1f", run_id, self._elapsed_ms(run_id))
        if log.isEnabledFor(logging.DEBUG):
            log.debug("tool output run_id=%s output=%r", run_id, output)

    async def on_tool_error(self, error, *, run_id, **kwargs):
        log.info(
            "tool failed run_id=%s duration_ms=%.1f error=%r",
            run_id, self._elapsed_ms(run_id), error,
        )
