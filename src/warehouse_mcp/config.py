from __future__ import annotations

import json
import os
from dataclasses import dataclass

from warehouse_mcp.masking import DEFAULT_PII_COLUMNS

TRANSPORTS = ("stdio", "streamable-http")


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _positive_int(name: str, default: str) -> int:
    raw = os.getenv(name, default).strip() or default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be an integer") from None
    if value <= 0:
        raise SystemExit(f"{name} must be greater than 0")
    return value


@dataclass(frozen=True)
class Settings:
    url: str
    max_rows: int = 200
    statement_timeout_ms: int = 5000
    allowed_schemas: frozenset[str] | None = None
    pii_columns: tuple[str, ...] = DEFAULT_PII_COLUMNS
    audit_log: str | None = "warehouse_audit.jsonl"
    row_filters: dict[str, str] | None = None  # {"table" or "schema.table": "SQL predicate"}
    max_plan_cost: float | None = None  # reject queries whose planner cost exceeds this (PostgreSQL)
    transport: str = "stdio"  # "stdio" or "streamable-http"
    host: str = "127.0.0.1"  # streamable-http only
    port: int = 8000  # streamable-http only
    auth_token: str | None = None  # streamable-http only: require "Authorization: Bearer <token>"
    oauth_issuer: str | None = None  # streamable-http only: validate OAuth access tokens (JWT) from this issuer
    oauth_audience: str | None = None
    oauth_jwks_url: str | None = None
    oauth_resource_url: str | None = None
    oauth_scopes: tuple[str, ...] = ()
    allow_write_role: bool = False  # Snowflake: start even if the role has write grants

    @classmethod
    def from_env(cls) -> Settings:
        url = os.getenv("WAREHOUSE_URL")
        if not url:
            raise SystemExit(
                "Set WAREHOUSE_URL, e.g. postgresql+psycopg://readonly@localhost/analytics "
                "or sqlite:///examples/demo.db"
            )
        schemas = _csv(os.getenv("WAREHOUSE_ALLOWED_SCHEMAS"))
        extra_pii = _csv(os.getenv("WAREHOUSE_PII_COLUMNS"))
        row_filters = None
        if os.getenv("WAREHOUSE_ROW_FILTERS"):
            try:
                row_filters = json.loads(os.environ["WAREHOUSE_ROW_FILTERS"])
            except json.JSONDecodeError as exc:
                raise SystemExit(f"WAREHOUSE_ROW_FILTERS is not valid JSON: {exc}") from None
            if not isinstance(row_filters, dict) or not all(isinstance(v, str) for v in row_filters.values()):
                raise SystemExit('WAREHOUSE_ROW_FILTERS must be a JSON object like {"customers": "region = \'EU\'"}')
        max_plan_cost = None
        if os.getenv("WAREHOUSE_MAX_PLAN_COST"):
            try:
                max_plan_cost = float(os.environ["WAREHOUSE_MAX_PLAN_COST"])
            except ValueError:
                raise SystemExit("WAREHOUSE_MAX_PLAN_COST must be a number") from None
            if max_plan_cost <= 0:
                raise SystemExit("WAREHOUSE_MAX_PLAN_COST must be greater than 0")
        transport = os.getenv("WAREHOUSE_TRANSPORT", "stdio").strip().lower() or "stdio"
        if transport not in TRANSPORTS:
            raise SystemExit(f"WAREHOUSE_TRANSPORT must be one of: {', '.join(TRANSPORTS)}")
        try:
            port = int(os.getenv("WAREHOUSE_PORT", "8000"))
        except ValueError:
            raise SystemExit("WAREHOUSE_PORT must be an integer") from None
        if not 1 <= port <= 65535:
            raise SystemExit("WAREHOUSE_PORT must be between 1 and 65535")
        auth_token = os.getenv("WAREHOUSE_AUTH_TOKEN", "").strip() or None
        if auth_token and len(auth_token) < 16:
            raise SystemExit("WAREHOUSE_AUTH_TOKEN must be at least 16 characters")
        oauth_issuer = os.getenv("WAREHOUSE_OAUTH_ISSUER", "").strip() or None
        oauth_audience = os.getenv("WAREHOUSE_OAUTH_AUDIENCE", "").strip() or None
        oauth_jwks_url = os.getenv("WAREHOUSE_OAUTH_JWKS_URL", "").strip() or None
        if oauth_issuer or oauth_audience or oauth_jwks_url:
            if not (oauth_issuer and oauth_audience and oauth_jwks_url):
                raise SystemExit(
                    "WAREHOUSE_OAUTH_ISSUER, WAREHOUSE_OAUTH_AUDIENCE and WAREHOUSE_OAUTH_JWKS_URL "
                    "must all be set to enable OAuth"
                )
            if auth_token:
                raise SystemExit("Set either WAREHOUSE_AUTH_TOKEN or the WAREHOUSE_OAUTH_* variables, not both")
            if transport != "streamable-http":
                raise SystemExit("WAREHOUSE_OAUTH_* requires WAREHOUSE_TRANSPORT=streamable-http")
            if not oauth_jwks_url.startswith("https://"):
                raise SystemExit("WAREHOUSE_OAUTH_JWKS_URL must be an https:// URL")
        oauth_resource = os.getenv("WAREHOUSE_OAUTH_RESOURCE_URL", "").strip() or None
        if oauth_resource:
            if not oauth_issuer:
                raise SystemExit("WAREHOUSE_OAUTH_RESOURCE_URL requires the WAREHOUSE_OAUTH_* variables")
            if not oauth_resource.startswith("https://"):
                raise SystemExit("WAREHOUSE_OAUTH_RESOURCE_URL must be an https:// URL")
        return cls(
            url=url,
            max_rows=_positive_int("WAREHOUSE_MAX_ROWS", "200"),
            statement_timeout_ms=_positive_int("WAREHOUSE_TIMEOUT_MS", "5000"),
            allowed_schemas=frozenset(s.lower() for s in schemas) or None,
            pii_columns=DEFAULT_PII_COLUMNS + tuple(extra_pii),
            audit_log=os.getenv("WAREHOUSE_AUDIT_LOG", "warehouse_audit.jsonl") or None,
            row_filters=row_filters,
            max_plan_cost=max_plan_cost,
            transport=transport,
            host=os.getenv("WAREHOUSE_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=port,
            auth_token=auth_token,
            oauth_issuer=oauth_issuer,
            oauth_audience=oauth_audience,
            oauth_jwks_url=oauth_jwks_url,
            oauth_resource_url=oauth_resource,
            oauth_scopes=tuple(_csv(os.getenv("WAREHOUSE_OAUTH_SCOPES"))),
            allow_write_role=os.getenv("WAREHOUSE_ALLOW_WRITE_ROLE", "").strip().lower() in ("1", "true", "yes"),
        )
