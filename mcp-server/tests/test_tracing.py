import logging

from vulnmcp.tracing import traced


async def test_traced_logs_duration(caplog):
    @traced("demo")
    async def add(a, b):
        return a + b

    with caplog.at_level(logging.INFO):
        assert await add(1, 2) == 3
    assert any("duration_ms" in r.getMessage() for r in caplog.records)


async def test_traced_logs_payloads_at_debug(caplog):
    @traced("demo")
    async def add(a, b):
        return a + b

    with caplog.at_level(logging.DEBUG):
        await add(1, 2)
    assert any("output=3" in r.getMessage() for r in caplog.records)
    assert any("input" in r.getMessage() for r in caplog.records)


async def test_traced_logs_failures(caplog):
    @traced("demo")
    async def boom():
        raise ValueError("nope")

    with caplog.at_level(logging.INFO):
        try:
            await boom()
        except ValueError:
            pass
    assert any("failed" in r.getMessage() for r in caplog.records)
