"""Builds and streams LangGraph ReAct agents for research and triage modes."""
import logging
import os
import time
from pathlib import Path
from typing import AsyncIterator

from langchain.agents import create_agent as create_react_agent
from langchain_mcp_adapters.client import MultiServerMCPClient

from .providers import get_provider
from .tracing import TraceCallbackHandler, flush_langfuse, get_langfuse_handler
from .triage import TriageParseError, parse_triage_output

log = logging.getLogger("cveagent.runner")

PROMPT_FILES = {"research": "cve-analyzer.md", "triage": "cve-triage.md"}


def load_prompt(mode: str) -> str:
    prompts_dir = Path(os.environ.get("PROMPTS_DIR", "/app/prompts"))
    return (prompts_dir / PROMPT_FILES[mode]).read_text()


async def build_tools(mode: str) -> list:
    client = MultiServerMCPClient(
        {
            "vulndata": {
                "url": os.environ.get("MCP_SERVER_URL", "http://mcp-server:8080/sse"),
                "transport": "sse",
            },
            "crawler": {
                "url": os.environ.get("CRAWL_MCP_SERVER_URL", "http://crawl4ai-mcp:8081/sse"),
                "transport": "sse",
            },
        }
    )
    tools = await client.get_tools(server_name="vulndata")
    if mode == "research":
        # crawl_url renders reference URLs with a headless browser; unreachable
        # crawler degrades research rather than failing the whole agent.
        try:
            tools += await client.get_tools(server_name="crawler")
        except Exception:
            log.warning("crawl4ai MCP server unreachable; research mode runs without crawl_url")
        # Tavily extract resolves reference URLs; search finds newly published resources.
        if os.environ.get("TAVILY_API_KEY"):
            from langchain_tavily import TavilyExtract, TavilySearch

            tools += [TavilyExtract(), TavilySearch(max_results=5)]
        else:
            log.warning("TAVILY_API_KEY not set; research mode runs without web extract/search")
    return tools


def _text_of(message_or_chunk) -> str:
    content = getattr(message_or_chunk, "content", "")
    if isinstance(content, str):
        return content
    return "".join(p.get("text", "") for p in content if isinstance(p, dict))


def _summarize(value, limit: int = 500) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


async def _repair_triage_json(model, raw_text: str, error: Exception) -> list[dict]:
    message = await model.ainvoke(
        [
            ("system", "You repair malformed JSON. Return only the corrected JSON list, no prose."),
            ("user", f"This output failed to parse ({error}):\n\n{raw_text}"),
        ]
    )
    return parse_triage_output(_text_of(message))


async def run_agent(
    mode: str, user_input: str, *, model=None, tools=None, model_name: str | None = None
) -> AsyncIterator[dict]:
    """Yields SSE-ready events; always terminates with 'result' or 'error'."""
    langfuse = get_langfuse_handler()
    try:
        yield {"event": "status", "data": {"message": "connecting to tools"}}
        if tools is None:
            tools = await build_tools(mode)
        if model is None:
            model = get_provider().get_chat_model(model_name)
        log.info("run start mode=%s model=%s", mode, getattr(model, "model_name", model_name))
        agent = create_react_agent(model, tools, system_prompt=load_prompt(mode))
        yield {"event": "status", "data": {"message": "analyzing"}}

        final_text = ""
        last_turn_text = ""
        starts: dict[str, float] = {}
        callbacks = [TraceCallbackHandler()]
        if langfuse is not None:
            callbacks.append(langfuse)
        config = {
            "callbacks": callbacks,
            "recursion_limit": 50,
            "run_name": f"cve-{mode}",
            "metadata": {"langfuse_tags": [mode], "mode": mode},
        }
        async for ev in agent.astream_events(
            {"messages": [("user", user_input)]}, version="v2", config=config
        ):
            kind = ev["event"]
            if kind == "on_chat_model_start":
                # Reset per LLM turn so last_turn_text holds only the final turn.
                last_turn_text = ""
            elif kind == "on_chat_model_stream":
                text = _text_of(ev["data"]["chunk"])
                if text:
                    last_turn_text += text
                    yield {"event": "token", "data": {"text": text}}
            elif kind == "on_tool_start":
                starts[ev["run_id"]] = time.perf_counter()
                yield {
                    "event": "tool_call",
                    "data": {
                        "phase": "start",
                        "name": ev["name"],
                        "input": _summarize(ev["data"].get("input")),
                    },
                }
            elif kind == "on_tool_end":
                elapsed = time.perf_counter() - starts.pop(ev["run_id"], time.perf_counter())
                yield {
                    "event": "tool_call",
                    "data": {
                        "phase": "end",
                        "name": ev["name"],
                        "duration_ms": round(elapsed * 1000, 1),
                        "output": _summarize(ev["data"].get("output")),
                    },
                }
            elif kind == "on_chain_end" and ev.get("name") == "LangGraph":
                messages = ev["data"]["output"]["messages"]
                final_text = _text_of(messages[-1]) if messages else ""

        if not final_text.strip():
            # Claude over OpenRouter streaming intermittently returns an empty
            # final message even though the full answer was streamed as tokens;
            # recover it from the last turn's tokens so triage/research still
            # get a result instead of failing to parse "".
            if last_turn_text.strip():
                log.info("final message empty; recovering answer from streamed tokens (mode=%s)", mode)
            final_text = last_turn_text

        if mode == "triage":
            try:
                rows = parse_triage_output(final_text)
            except TriageParseError as exc:
                log.warning("triage parse failed (%s); attempting one repair", exc)
                rows = await _repair_triage_json(model, final_text, exc)
            yield {"event": "result", "data": {"rows": rows}}
        else:
            yield {"event": "result", "data": {"markdown": final_text}}
    except Exception as exc:
        log.exception("agent run failed (mode=%s)", mode)
        yield {"event": "error", "data": {"message": str(exc)}}
    finally:
        if langfuse is not None:
            flush_langfuse()
