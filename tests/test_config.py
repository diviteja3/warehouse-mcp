import pytest

from warehouse_mcp.config import Settings


@pytest.fixture(autouse=True)
def _url(monkeypatch):
    monkeypatch.setenv("WAREHOUSE_URL", "sqlite://")


def test_defaults():
    s = Settings.from_env()
    assert s.max_rows == 200
    assert s.statement_timeout_ms == 5000


def test_custom_values(monkeypatch):
    monkeypatch.setenv("WAREHOUSE_MAX_ROWS", "50")
    monkeypatch.setenv("WAREHOUSE_TIMEOUT_MS", "1500")
    s = Settings.from_env()
    assert (s.max_rows, s.statement_timeout_ms) == (50, 1500)


@pytest.mark.parametrize("name", ["WAREHOUSE_MAX_ROWS", "WAREHOUSE_TIMEOUT_MS"])
@pytest.mark.parametrize("value", ["abc", "1.5"])
def test_non_integer_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match=f"{name} must be an integer"):
        Settings.from_env()


@pytest.mark.parametrize("name", ["WAREHOUSE_MAX_ROWS", "WAREHOUSE_TIMEOUT_MS"])
@pytest.mark.parametrize("value", ["0", "-5"])
def test_non_positive_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match=f"{name} must be greater than 0"):
        Settings.from_env()


def test_blank_uses_default(monkeypatch):
    monkeypatch.setenv("WAREHOUSE_MAX_ROWS", "  ")
    assert Settings.from_env().max_rows == 200
