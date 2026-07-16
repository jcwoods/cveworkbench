import logging

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from cveagent import auth


def test_env_token_pinned(monkeypatch, caplog):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "pinned-token")
    with caplog.at_level(logging.INFO):
        token = auth.init_token()
    assert token == "pinned-token"
    assert any("pinned-token" in r.getMessage() for r in caplog.records)


def test_random_token_generated_and_logged(monkeypatch, caplog):
    monkeypatch.delenv("AGENT_BEARER_TOKEN", raising=False)
    with caplog.at_level(logging.INFO):
        token = auth.init_token()
    assert len(token) >= 32
    assert any(token in r.getMessage() for r in caplog.records)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AGENT_BEARER_TOKEN", "pinned-token")
    auth.init_token()
    app = FastAPI()

    @app.get("/protected", dependencies=[Depends(auth.require_bearer)])
    def protected():
        return {"ok": True}

    return TestClient(app)


def test_missing_header_rejected(client):
    assert client.get("/protected").status_code == 401


def test_wrong_token_rejected(client):
    resp = client.get("/protected", headers={"Authorization": "Bearer nope"})
    assert resp.status_code == 401


def test_correct_token_accepted(client):
    resp = client.get("/protected", headers={"Authorization": "Bearer pinned-token"})
    assert resp.status_code == 200
