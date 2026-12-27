import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from warehouse_mcp.auth import JWTAuth, user_from_scope
from warehouse_mcp.config import Settings

ISS, AUD = "https://idp.example.com/", "warehouse-mcp"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJwks:
    """Stands in for PyJWKClient so no network is needed."""

    def get_signing_key_from_jwt(self, token):
        class K:
            key = KEY.public_key()

        return K()


def make_token(key=KEY, **overrides):
    claims = {"iss": ISS, "aud": AUD, "sub": "alice", "exp": int(time.time()) + 300, "scope": "warehouse:read"}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


def client(scopes=()):
    inner = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("ok"), methods=["GET", "POST"])])
    app = JWTAuth(inner, jwks_url="unused", issuer=ISS, audience=AUD, required_scopes=scopes, jwk_client=FakeJwks())
    return TestClient(app)


def get(c, token):
    return c.get("/mcp", headers={"Authorization": f"Bearer {token}"})


def test_valid_token_passes():
    r = get(client(), make_token())
    assert (r.status_code, r.text) == (200, "ok")


@pytest.mark.parametrize(
    "token",
    [
        make_token(exp=int(time.time()) - 10),
        make_token(aud="someone-else"),
        make_token(iss="https://evil.example.com/"),
        make_token(key=OTHER_KEY),
        make_token(exp=None),
        "not-a-jwt",
    ],
    ids=["expired", "wrong-aud", "wrong-iss", "bad-signature", "no-exp", "garbage"],
)
def test_bad_tokens_rejected(token):
    r = get(client(), token)
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")


def test_missing_header_rejected():
    assert client().get("/mcp").status_code == 401


def test_alg_none_rejected():
    forged = jwt.encode({"iss": ISS, "aud": AUD, "exp": int(time.time()) + 300}, None, algorithm="none")
    assert get(client(), forged).status_code == 401


def test_hs256_signed_with_public_key_rejected():
    forged = jwt.encode({"iss": ISS, "aud": AUD, "exp": int(time.time()) + 300}, "secret" * 8, algorithm="HS256")
    assert get(client(), forged).status_code == 401


def test_required_scopes():
    c = client(scopes=("warehouse:read",))
    assert get(c, make_token()).status_code == 200
    assert get(c, make_token(scope="other")).status_code == 401
    assert get(c, make_token(scope=None)).status_code == 401
    assert get(c, make_token(scope=None, scp=["warehouse:read"])).status_code == 200


def _env(monkeypatch, **kw):
    monkeypatch.setenv("WAREHOUSE_URL", "sqlite://")
    for k in ("WAREHOUSE_TRANSPORT", "WAREHOUSE_AUTH_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    for k, v in kw.items():
        monkeypatch.setenv(k, v)


OAUTH = {
    "WAREHOUSE_TRANSPORT": "streamable-http",
    "WAREHOUSE_OAUTH_ISSUER": ISS,
    "WAREHOUSE_OAUTH_AUDIENCE": AUD,
    "WAREHOUSE_OAUTH_JWKS_URL": "https://idp.example.com/.well-known/jwks.json",
}


def test_oauth_settings(monkeypatch):
    _env(monkeypatch, **OAUTH, WAREHOUSE_OAUTH_SCOPES="a, b")
    s = Settings.from_env()
    assert (s.oauth_issuer, s.oauth_audience, s.oauth_scopes) == (ISS, AUD, ("a", "b"))


@pytest.mark.parametrize("missing", ["WAREHOUSE_OAUTH_ISSUER", "WAREHOUSE_OAUTH_AUDIENCE", "WAREHOUSE_OAUTH_JWKS_URL"])
def test_partial_oauth_config_exits(monkeypatch, missing):
    _env(monkeypatch, **{k: v for k, v in OAUTH.items() if k != missing})
    with pytest.raises(SystemExit, match="must all be set"):
        Settings.from_env()


def test_oauth_and_token_conflict(monkeypatch):
    _env(monkeypatch, **OAUTH, WAREHOUSE_AUTH_TOKEN="s3cret-token-value-123")
    with pytest.raises(SystemExit, match="not both"):
        Settings.from_env()


def test_oauth_requires_http_transport(monkeypatch):
    _env(monkeypatch, **{**OAUTH, "WAREHOUSE_TRANSPORT": "stdio"})
    with pytest.raises(SystemExit, match="streamable-http"):
        Settings.from_env()


def test_jwks_must_be_https(monkeypatch):
    _env(monkeypatch, **{**OAUTH, "WAREHOUSE_OAUTH_JWKS_URL": "http://idp/jwks"})
    with pytest.raises(SystemExit, match="https"):
        Settings.from_env()


def test_run_server_wraps_app_with_jwt(monkeypatch):
    import uvicorn

    from warehouse_mcp.server import run_server

    class FakeServer:
        def streamable_http_app(self, **kw):
            return Starlette()

    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(app=app))
    run_server(
        FakeServer(),
        Settings(
            url="sqlite://",
            transport="streamable-http",
            oauth_issuer=ISS,
            oauth_audience=AUD,
            oauth_jwks_url="https://idp.example.com/jwks",
        ),
    )
    assert isinstance(seen["app"], JWTAuth)


RESOURCE = "https://mcp.example.com"


def resource_client():
    inner = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("ok"), methods=["GET", "POST"])])
    app = JWTAuth(inner, jwks_url="unused", issuer=ISS, audience=AUD, jwk_client=FakeJwks(), resource_url=RESOURCE)
    return TestClient(app)


def test_discovery_metadata_is_public():
    r = resource_client().get("/.well-known/oauth-protected-resource")
    assert r.status_code == 200
    assert r.json() == {
        "resource": RESOURCE,
        "authorization_servers": [ISS],
        "bearer_methods_supported": ["header"],
    }


def test_discovery_lists_scopes():
    inner = Starlette()
    app = JWTAuth(
        inner,
        jwks_url="x",
        issuer=ISS,
        audience=AUD,
        jwk_client=FakeJwks(),
        resource_url=RESOURCE,
        required_scopes=("b", "a"),
    )
    assert app.metadata()["scopes_supported"] == ["a", "b"]


def test_no_discovery_without_resource_url():
    assert client().get("/.well-known/oauth-protected-resource").status_code == 401


def test_401_points_at_metadata():
    r = resource_client().get("/mcp")
    assert r.status_code == 401
    assert f'resource_metadata="{RESOURCE}/.well-known/oauth-protected-resource"' in r.headers["www-authenticate"]


def test_401_without_resource_url_has_no_metadata_hint():
    assert "resource_metadata" not in client().get("/mcp").headers["www-authenticate"]


def test_subject_recorded_for_downstream():
    seen = {}

    def endpoint(request):
        seen["user"] = user_from_scope(request.scope)
        return PlainTextResponse("ok")

    app = JWTAuth(
        Starlette(routes=[Route("/mcp", endpoint)]), jwks_url="x", issuer=ISS, audience=AUD, jwk_client=FakeJwks()
    )
    assert get(TestClient(app), make_token(sub="alice@example.com")).status_code == 200
    assert seen["user"] == "alice@example.com"


def test_resource_url_settings(monkeypatch):
    _env(monkeypatch, **OAUTH, WAREHOUSE_OAUTH_RESOURCE_URL=RESOURCE + "/")
    assert Settings.from_env().oauth_resource_url == RESOURCE + "/"
    _env(monkeypatch, **OAUTH, WAREHOUSE_OAUTH_RESOURCE_URL="http://mcp.example.com")
    with pytest.raises(SystemExit, match="https"):
        Settings.from_env()


def test_resource_url_requires_oauth(monkeypatch):
    _env(monkeypatch, WAREHOUSE_OAUTH_RESOURCE_URL=RESOURCE)
    monkeypatch.delenv("WAREHOUSE_OAUTH_ISSUER", raising=False)
    with pytest.raises(SystemExit, match="requires"):
        Settings.from_env()


def test_audit_log_records_user_over_real_http(make_server, read_audit, monkeypatch):
    """Full path: JWT in, tool call over streamable HTTP, user in the audit line."""
    import asyncio

    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    server = make_server()
    inner = server.streamable_http_app(host="127.0.0.1")
    app = JWTAuth(inner, jwks_url="x", issuer=ISS, audience=AUD, jwk_client=FakeJwks())

    async def scenario():
        async with inner.router.lifespan_context(inner):
            transport = httpx2.ASGITransport(app=app)
            http = httpx2.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
                headers={"Authorization": f"Bearer {make_token(sub='alice')}"},
            )
            async with http, Client(streamable_http_client("http://127.0.0.1:8000/mcp", http_client=http)) as c:
                await c.call_tool("list_tables", {})

    asyncio.run(scenario())
    entries = read_audit()
    assert entries and entries[-1]["tool"] == "list_tables" and entries[-1]["user"] == "alice"


async def test_no_user_field_without_http(make_server, read_audit):
    from mcp import Client

    async with Client(make_server()) as c:
        await c.call_tool("list_tables", {})
    assert "user" not in read_audit()[-1]
