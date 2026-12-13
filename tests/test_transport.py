import pytest

from warehouse_mcp.config import Settings
from warehouse_mcp.server import run_server


def _env(monkeypatch, **kw):
    monkeypatch.setenv("WAREHOUSE_URL", "sqlite://")
    for k in ("WAREHOUSE_TRANSPORT", "WAREHOUSE_HOST", "WAREHOUSE_PORT"):
        monkeypatch.delenv(k, raising=False)
    for k, v in kw.items():
        monkeypatch.setenv(k, v)


def test_defaults_to_stdio_on_loopback(monkeypatch):
    _env(monkeypatch)
    s = Settings.from_env()
    assert (s.transport, s.host, s.port) == ("stdio", "127.0.0.1", 8000)


def test_http_settings(monkeypatch):
    _env(monkeypatch, WAREHOUSE_TRANSPORT="Streamable-HTTP", WAREHOUSE_HOST="0.0.0.0", WAREHOUSE_PORT="9100")
    s = Settings.from_env()
    assert (s.transport, s.host, s.port) == ("streamable-http", "0.0.0.0", 9100)


@pytest.mark.parametrize(
    "kw",
    [{"WAREHOUSE_TRANSPORT": "sse"}, {"WAREHOUSE_PORT": "abc"}, {"WAREHOUSE_PORT": "0"}, {"WAREHOUSE_PORT": "70000"}],
)
def test_invalid_values_exit(monkeypatch, kw):
    _env(monkeypatch, **kw)
    with pytest.raises(SystemExit):
        Settings.from_env()


class Recorder:
    def run(self, *args, **kwargs):
        self.call = (args, kwargs)


def test_run_server_dispatch():
    r = Recorder()
    run_server(r, Settings(url="sqlite://"))
    assert r.call == (("stdio",), {})
    run_server(r, Settings(url="sqlite://", transport="streamable-http", host="127.0.0.1", port=9000))
    assert r.call == (("streamable-http",), {"host": "127.0.0.1", "port": 9000})


def test_auth_token_setting(monkeypatch):
    _env(monkeypatch, WAREHOUSE_AUTH_TOKEN="  s3cret-token-value-123  ")
    assert Settings.from_env().auth_token == "s3cret-token-value-123"
    monkeypatch.delenv("WAREHOUSE_AUTH_TOKEN")
    assert Settings.from_env().auth_token is None


def test_short_auth_token_exits(monkeypatch):
    _env(monkeypatch, WAREHOUSE_AUTH_TOKEN="short")
    with pytest.raises(SystemExit):
        Settings.from_env()
