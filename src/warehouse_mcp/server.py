"""MCP server exposing a SQL warehouse to agents, read-only and audited."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from warehouse_mcp.audit import AuditLog
from warehouse_mcp.auth import BearerTokenAuth, JWTAuth, user_from_scope
from warehouse_mcp.config import Settings
from warehouse_mcp.db import QueryTimeout, Warehouse
from warehouse_mcp.masking import PiiPolicy
from warehouse_mcp.row_filters import parse_row_filters
from warehouse_mcp.sql_guard import QueryRejected, guard
from warehouse_mcp.telemetry import traced

INSTRUCTIONS = """Read-only access to an analytics database.
Workflow: call list_tables, then describe_table for the tables you need, then run_query.
Only single SELECT statements are accepted. Results are capped and PII columns are masked;
`truncated: true` means more rows exist, so aggregate or filter instead of paging through raw rows.
If a query is rejected, the error says why; fix the query rather than retrying it unchanged."""

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def create_server(settings: Settings, warehouse: Warehouse | None = None) -> MCPServer:
    wh = warehouse or Warehouse(settings.url, settings.statement_timeout_ms)
    if not settings.allow_write_role:
        writes = wh.check_read_only_role()
        if writes:
            raise SystemExit(
                "Refusing to start: the credentials can write ("
                + "; ".join(writes[:5])
                + "). Use a SELECT-only role (BigQuery: Data Viewer + Job User only), "
                + "or set WAREHOUSE_ALLOW_WRITE_ROLE=1 to override."
            )
    pii = PiiPolicy(settings.pii_columns)
    audit = AuditLog(settings.audit_log)
    row_filters = parse_row_filters(settings.row_filters or {}, wh.sqlglot_dialect)

    def record(ctx: Context, tool: str, **fields: Any) -> None:
        request = ctx.request_context.request
        user = user_from_scope(getattr(request, "scope", None))
        # Agents put literals in their SQL (WHERE email = 'a@b.co'); keep those out of the log.
        for key in ("sql", "reason"):
            if isinstance(fields.get(key), str):
                fields[key] = pii.mask_text(fields[key])
        audit.record(tool, **({"user": user} if user else {}), **fields)

    server = MCPServer(name="warehouse-mcp", version="0.1.0", instructions=INSTRUCTIONS)

    @server.tool(annotations=READ_ONLY)
    @traced("list_tables")
    def list_tables(ctx: Context) -> dict[str, Any]:
        """List the tables and views you can query."""
        tables = wh.list_tables(settings.allowed_schemas)
        record(ctx, "list_tables", status="ok", count=len(tables))
        return {"tables": tables}

    @server.tool(annotations=READ_ONLY)
    @traced("describe_table")
    def describe_table(ctx: Context, table: str, schema: str | None = None) -> dict[str, Any]:
        """Columns, types, primary key and foreign keys for one table. Columns treated as PII are flagged."""
        if settings.allowed_schemas is not None and schema and schema.lower() not in settings.allowed_schemas:
            record(ctx, "describe_table", status="rejected", table=table, schema=schema)
            raise ToolError(f"Schema {schema!r} is not in the allowed list.")
        try:
            info = wh.describe_table(table, schema)
        except LookupError as exc:
            record(ctx, "describe_table", status="not_found", table=table, schema=schema)
            raise ToolError(str(exc)) from None
        for col in info["columns"]:
            col["pii_masked"] = pii.is_pii_column(col["name"])
        record(ctx, "describe_table", status="ok", table=table, schema=schema)
        return info

    @server.tool(annotations=READ_ONLY)
    @traced("run_query")
    def run_query(ctx: Context, sql: str) -> dict[str, Any]:
        """Run one read-only SELECT. Returns columns, rows (capped), whether the result was truncated,
        which columns were masked as PII, and which tables were narrowed by a row-level filter."""
        started = time.perf_counter()
        try:
            q = guard(
                sql,
                dialect=wh.sqlglot_dialect,
                max_rows=settings.max_rows,
                allowed_schemas=settings.allowed_schemas,
                is_pii=pii.is_pii_column,
                row_filters=row_filters,
            )
        except QueryRejected as exc:
            record(ctx, "run_query", status="rejected", sql=sql, reason=str(exc))
            raise ToolError(f"Query rejected: {exc}") from None

        if settings.max_plan_cost is not None:
            try:
                est = wh.estimate(q.sql)
            except Exception as exc:
                message = str(exc).splitlines()[0][:300]
                record(ctx, "run_query", status="error", sql=sql, tables=q.tables, error=type(exc).__name__)
                raise ToolError(f"Database error: {message}") from None
            if est is not None and est.total_cost > settings.max_plan_cost:
                record(
                    ctx,
                    "run_query",
                    status="rejected",
                    sql=sql,
                    tables=q.tables,
                    reason="plan cost",
                    plan_cost=est.total_cost,
                )
                raise ToolError(
                    f"Query rejected: estimated plan cost {est.total_cost:.0f} exceeds the limit of "
                    f"{settings.max_plan_cost:.0f} (about {est.plan_rows:.0f} rows). "
                    "Add selective filters or aggregate, then try again."
                )

        try:
            result = wh.run(q.sql, settings.max_rows)
        except QueryTimeout as exc:
            record(ctx, "run_query", status="timeout", sql=sql, tables=q.tables)
            raise ToolError(str(exc)) from None
        except Exception as exc:  # database errors: report the class and first line only
            message = str(exc).splitlines()[0][:300]
            record(ctx, "run_query", status="error", sql=sql, tables=q.tables, error=type(exc).__name__)
            raise ToolError(f"Database error: {message}") from None

        rows, masked = pii.apply(result.columns, result.rows, q.pii_outputs)
        elapsed = round((time.perf_counter() - started) * 1000)
        record(
            ctx,
            "run_query",
            status="ok",
            sql=sql,
            tables=q.tables,
            rows=len(rows),
            truncated=result.truncated,
            masked_columns=masked,
            filtered_tables=q.filtered_tables,
            ms=elapsed,
        )
        return {
            "columns": result.columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": result.truncated,
            "masked_columns": masked,
            "filtered_tables": q.filtered_tables,
            "elapsed_ms": elapsed,
        }

    return server


def run_server(server: MCPServer, settings: Settings) -> None:
    if settings.transport == "streamable-http":
        if settings.auth_token or settings.oauth_issuer:
            import uvicorn

            inner = server.streamable_http_app(host=settings.host)
            if settings.oauth_issuer:
                app = JWTAuth(
                    inner,
                    jwks_url=settings.oauth_jwks_url,
                    issuer=settings.oauth_issuer,
                    audience=settings.oauth_audience,
                    required_scopes=settings.oauth_scopes,
                    resource_url=settings.oauth_resource_url,
                )
            else:
                app = BearerTokenAuth(inner, settings.auth_token)
            uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")
        else:
            server.run("streamable-http", host=settings.host, port=settings.port)
    else:
        server.run("stdio")


def main() -> None:
    settings = Settings.from_env()
    run_server(create_server(settings), settings)


if __name__ == "__main__":
    main()
