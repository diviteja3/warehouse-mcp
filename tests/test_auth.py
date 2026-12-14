import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from warehouse_mcp.auth import BearerTokenAuth

TOKEN = "correct-horse-battery"


@pytest.fixture
def client():
    inner = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("ok"), methods=["GET", "POST"])])
    return TestClient(BearerTokenAuth(inner, TOKEN))


def test_valid_token_passes(client):
    r = client.get("/mcp", headers={"Authorization": f"Bearer {TOKEN}"})
    assert (r.status_code, r.text) == (200, "ok")


def test_scheme_is_case_insensitive(client):
    assert client.get("/mcp", headers={"Authorization": f"bearer {TOKEN}"}).status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong"},
        {"Authorization": TOKEN},
        {"Authorization": f"Basic {TOKEN}"},
        {"Authorization": "Bearer "},
    ],
)
def test_bad_credentials_rejected(client, headers):
    r = client.post("/mcp", headers=headers)
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")
    assert r.json()["error"] == "unauthorized"


def test_run_server_wraps_app_when_token_set(monkeypatch):
    import uvicorn

    from warehouse_mcp.config import Settings
    from warehouse_mcp.server import run_server

    class FakeServer:
        def streamable_http_app(self, **kw):
            return Starlette()

    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(app=app, **kw))
    run_server(FakeServer(), Settings(url="sqlite://", transport="streamable-http", auth_token=TOKEN))
    assert isinstance(seen["app"], BearerTokenAuth)
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 8000)
