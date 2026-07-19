import json

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk

from cveagent import runner


class StubAgent:
    def __init__(self, events, captured=None):
        self._events = events
        self._captured = captured

    async def astream_events(self, *args, **kwargs):
        if self._captured is not None:
            self._captured["config"] = kwargs.get("config")
        for ev in self._events:
            yield ev


def make_events(final_text):
    return [
        {
            "event": "on_tool_start",
            "name": "get_vulnerability",
            "run_id": "r1",
            "data": {"input": {"vuln_id": "CVE-2024-3094"}},
        },
        {
            "event": "on_tool_end",
            "name": "get_vulnerability",
            "run_id": "r1",
            "data": {"output": '{"id": "CVE-2024-3094"}'},
        },
        {"event": "on_chat_model_stream", "data": {"chunk": AIMessageChunk(content="Analyzing ")}},
        {
            "event": "on_chain_end",
            "name": "LangGraph",
            "data": {"output": {"messages": [AIMessage(content=final_text)]}},
        },
    ]


def make_streamed_only_events(answer):
    """The model streams the full answer as tokens, but the graph's final
    message comes back empty — the intermittent Claude/OpenRouter streaming case
    where relying on messages[-1] alone loses the answer."""
    return [
        {"event": "on_chat_model_start", "data": {}},
        {"event": "on_chat_model_stream", "data": {"chunk": AIMessageChunk(content=answer[: len(answer) // 2])}},
        {"event": "on_chat_model_stream", "data": {"chunk": AIMessageChunk(content=answer[len(answer) // 2 :])}},
        {
            "event": "on_chain_end",
            "name": "LangGraph",
            "data": {"output": {"messages": [AIMessage(content="")]}},
        },
    ]


@pytest.fixture
def prompts(monkeypatch, tmp_path):
    (tmp_path / "cve-analyzer.md").write_text("You are a research analyst.")
    (tmp_path / "cve-triage.md").write_text("You are a triage analyst.")
    monkeypatch.setenv("PROMPTS_DIR", str(tmp_path))


async def collect(gen):
    return [ev async for ev in gen]


async def test_research_stream_event_order(monkeypatch, prompts):
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events("# Report"))
    )
    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))
    kinds = [e["event"] for e in events]
    assert kinds == ["status", "status", "tool_call", "tool_call", "token", "result"]
    assert events[2]["data"]["phase"] == "start"
    assert "duration_ms" in events[3]["data"]
    assert events[4]["data"]["text"] == "Analyzing "
    assert events[-1]["data"]["markdown"] == "# Report"


async def test_triage_result_is_validated_rows(monkeypatch, prompts):
    final = json.dumps(
        [{"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
          "product": "log4j-core", "versions": ["<2.3.1"], "summary": "s", "desc": "d"}]
    )
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events(final))
    )
    events = await collect(runner.run_agent("triage", "CVE-2021-44228", model=object(), tools=[]))
    assert events[-1]["event"] == "result"
    assert events[-1]["data"]["rows"][0]["priority"] == "P0"


async def test_failure_yields_terminal_error(monkeypatch, prompts):
    def boom(*a, **k):
        raise RuntimeError("model exploded")

    monkeypatch.setattr(runner, "create_react_agent", boom)
    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))
    assert events[-1]["event"] == "error"
    assert "model exploded" in events[-1]["data"]["message"]


def test_load_prompt_reads_mode_file(prompts):
    assert runner.load_prompt("research") == "You are a research analyst."
    assert runner.load_prompt("triage") == "You are a triage analyst."


async def test_research_falls_back_to_streamed_text_when_final_message_empty(monkeypatch, prompts):
    monkeypatch.setattr(
        runner, "create_react_agent",
        lambda *a, **k: StubAgent(make_streamed_only_events("# Streamed Report")),
    )
    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))
    assert events[-1]["event"] == "result"
    assert events[-1]["data"]["markdown"] == "# Streamed Report"


async def test_triage_falls_back_to_streamed_json_when_final_message_empty(monkeypatch, prompts):
    answer = json.dumps(
        [{"id": "CVE-2021-44228", "priority": "P0", "vendor": "apache",
          "product": "log4j-core", "versions": ["<2.3.1"], "summary": "s", "desc": "d"}]
    )
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_streamed_only_events(answer))
    )
    events = await collect(runner.run_agent("triage", "CVE-2021-44228", model=object(), tools=[]))
    assert events[-1]["event"] == "result"
    assert events[-1]["data"]["rows"][0]["priority"] == "P0"


async def test_langfuse_handler_wired_and_flushed_when_enabled(monkeypatch, prompts):
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-test")
    monkeypatch.setenv("LANGFUSE_HOST", "http://langfuse.invalid:3000")
    flushed = {"n": 0}
    monkeypatch.setattr(runner, "flush_langfuse", lambda: flushed.__setitem__("n", flushed["n"] + 1))
    captured = {}
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events("# R"), captured)
    )

    events = await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))

    assert events[-1]["event"] == "result"
    cfg = captured["config"]
    assert cfg["metadata"] == {"langfuse_tags": ["research"], "mode": "research"}
    # local trace handler + the langfuse handler
    assert len(cfg["callbacks"]) == 2
    assert flushed["n"] == 1  # flushed once in finally


async def test_no_flush_when_langfuse_disabled(monkeypatch, prompts):
    monkeypatch.delenv("LANGFUSE_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("LANGFUSE_SECRET_KEY", raising=False)
    flushed = {"n": 0}
    monkeypatch.setattr(runner, "flush_langfuse", lambda: flushed.__setitem__("n", flushed["n"] + 1))
    captured = {}
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events("# R"), captured)
    )

    await collect(runner.run_agent("research", "CVE-2024-3094", model=object(), tools=[]))

    assert len(captured["config"]["callbacks"]) == 1  # only the local trace handler
    assert flushed["n"] == 0


async def test_model_name_reaches_provider(monkeypatch, prompts):
    captured = {}

    class FakeProvider:
        def get_chat_model(self, model=None):
            captured["model"] = model
            return object()

    monkeypatch.setattr(runner, "get_provider", lambda: FakeProvider())
    monkeypatch.setattr(
        runner, "create_react_agent", lambda *a, **k: StubAgent(make_events("# R"))
    )
    await collect(runner.run_agent("research", "CVE-2024-3094", tools=[], model_name="deepseek/deepseek-r1"))
    assert captured["model"] == "deepseek/deepseek-r1"
