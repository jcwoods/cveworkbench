"""Structured call tracing: every traced call logs a duration; DEBUG adds payloads."""
import functools
import logging
import os
import time


def setup_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def traced(name: str):
    """Decorate an async callable: log start/duration at INFO, I/O payloads at DEBUG."""
    log = logging.getLogger(f"trace.{name}")

    def decorator(fn):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            if log.isEnabledFor(logging.DEBUG):
                log.debug("input args=%r kwargs=%r", args, kwargs)
            start = time.perf_counter()
            try:
                result = await fn(*args, **kwargs)
            except Exception as exc:
                log.info(
                    "failed duration_ms=%.1f error=%r",
                    (time.perf_counter() - start) * 1000,
                    exc,
                )
                raise
            log.info("ok duration_ms=%.1f", (time.perf_counter() - start) * 1000)
            if log.isEnabledFor(logging.DEBUG):
                log.debug("output=%r", result)
            return result

        return wrapper

    return decorator
