"""FastAPI app: bearer-protected SSE endpoints for research and triage runs."""
import json
import os

import uvicorn
from fastapi import Depends, FastAPI
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from .auth import init_token, require_bearer
from .config import log_key_format_warnings
from .runner import run_agent
from .tracing import setup_logging

app = FastAPI(title="cveworkbench-agent")


class ResearchRequest(BaseModel):
    id: str
    model: str | None = Field(default=None, max_length=100)


class TriageRequest(BaseModel):
    ids: list[str]
    model: str | None = Field(default=None, max_length=100)


async def _to_sse(events):
    async for ev in events:
        yield {"event": ev["event"], "data": json.dumps(ev["data"])}


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.post("/api/research", dependencies=[Depends(require_bearer)])
async def research(req: ResearchRequest):
    return EventSourceResponse(_to_sse(run_agent("research", req.id.strip(), model_name=req.model)))


@app.post("/api/triage", dependencies=[Depends(require_bearer)])
async def triage(req: TriageRequest):
    ids = [i.strip() for i in req.ids if i.strip()]
    return EventSourceResponse(_to_sse(run_agent("triage", "\n".join(ids), model_name=req.model)))


def main() -> None:
    setup_logging()
    log_key_format_warnings()
    init_token()
    uvicorn.run(
        app,
        host=os.environ.get("AGENT_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENT_PORT", "8000")),
    )


if __name__ == "__main__":
    main()
