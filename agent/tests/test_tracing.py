import logging
from uuid import uuid4

from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, LLMResult

from cveagent.tracing import TraceCallbackHandler


async def test_llm_calls_logged_with_duration(caplog):
    handler = TraceCallbackHandler()
    run_id = uuid4()
    result = LLMResult(
        generations=[[ChatGeneration(message=AIMessage(content="hi"))]],
        llm_output={"token_usage": {"total_tokens": 5}},
    )
    with caplog.at_level(logging.INFO):
        await handler.on_chat_model_start({}, [[]], run_id=run_id)
        await handler.on_llm_end(result, run_id=run_id)
    messages = [r.getMessage() for r in caplog.records]
    assert any("llm call start" in m for m in messages)
    assert any("duration_ms" in m for m in messages)


async def test_tool_calls_logged_with_duration(caplog):
    handler = TraceCallbackHandler()
    run_id = uuid4()
    with caplog.at_level(logging.DEBUG):
        await handler.on_tool_start({"name": "get_vulnerability"}, "CVE-2024-3094", run_id=run_id)
        await handler.on_tool_end("{}", run_id=run_id)
    messages = [r.getMessage() for r in caplog.records]
    assert any("get_vulnerability" in m for m in messages)
    assert any("duration_ms" in m for m in messages)
    assert any("CVE-2024-3094" in m for m in messages)  # DEBUG payload
