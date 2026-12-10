"""Database access with read-only enforced by the database, not just by us.

- PostgreSQL: each query runs in `SET TRANSACTION READ ONLY` with a
  `SET LOCAL statement_timeout`, so writes fail and runaway queries stop at
  the server even if the SQL guard missed something.
- SQLite: connections set `PRAGMA query_only = ON` and a progress handler
  stops queries that exceed the timeout.

- Snowflake: each connection runs `ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS`,
  so runaway queries stop at the server. Snowflake has no read-only session
  mode, so writes must be prevented with a SELECT-only role.

- BigQuery: no read-only session mode either, so at startup the server asks
  Google (`testIamPermissions` on the project) whether the credentials can write
  tables or data, and refuses to start if they can.

Use a database role with SELECT-only grants in production as well. Each layer
assumes the others might fail.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine


class QueryTimeout(RuntimeError):
    pass


@dataclass
class QueryResult:
    columns: list[str]
    rows: list[list[Any]]
    truncated: bool
    elapsed_ms: int


@dataclass
class PlanEstimate:
    total_cost: float
    plan_rows: float


def parse_pg_plan(raw: Any) -> PlanEstimate:
    """Read the root node of `EXPLAIN (FORMAT JSON)` output."""
    if isinstance(raw, str):
        raw = json.loads(raw)
    plan = raw[0]["Plan"]
    return PlanEstimate(float(plan["Total Cost"]), float(plan["Plan Rows"]))


def session_statements(dialect: str, timeout_ms: int) -> list[str]:
    """Statements to run on a fresh connection to enforce limits at the server."""
    if dialect == "postgresql":
        return ["SET TRANSACTION READ ONLY", f"SET LOCAL statement_timeout = {int(timeout_ms)}"]
    if dialect == "snowflake":
        seconds = max(1, -(-int(timeout_ms) // 1000))  # Snowflake only accepts whole seconds; round up
        return [f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {seconds}"]
    return []


WRITE_PRIVILEGES = frozenset(
    {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "OWNERSHIP", "CREATE TABLE", "CREATE VIEW", "CREATE SCHEMA", "ALL"}
)


def find_write_privileges(role: str, fetch_grants: Callable[[str], list[dict]]) -> list[str]:
    """Walk a Snowflake role and the roles it inherits; list grants that allow writes.

    `fetch_grants(role)` returns the rows of `SHOW GRANTS TO ROLE <role>` as dicts with
    lower-case keys (privilege, granted_on, name).
    """
    found: list[str] = []
    seen: set[str] = set()
    queue = [role]
    while queue:
        current = queue.pop()
        if current.upper() in seen:
            continue
        seen.add(current.upper())
        for row in fetch_grants(current):
            privilege = str(row.get("privilege", "")).upper()
            granted_on = str(row.get("granted_on", "")).upper()
            name = str(row.get("name", ""))
            if granted_on == "ROLE":
                if privilege in ("USAGE", "OWNERSHIP") or privilege == "":
                    queue.append(name)
                continue
            if privilege in WRITE_PRIVILEGES:
                found.append(f"{privilege} on {granted_on} {name} (via role {current})")
    return found


BIGQUERY_WRITE_PERMISSIONS = (
    "bigquery.tables.create",
    "bigquery.tables.update",
    "bigquery.tables.updateData",
    "bigquery.tables.delete",
    "bigquery.datasets.create",
    "bigquery.datasets.update",
    "bigquery.datasets.delete",
    "bigquery.routines.create",
    "bigquery.routines.update",
)


def find_bigquery_write_permissions(project: str, test_permissions: Callable[[str, list[str]], list[str]]) -> list[str]:
    """List write permissions the credentials hold on a BigQuery project.

    `test_permissions(project, permissions)` returns the subset that is granted
    (the `permissions` field of the Resource Manager `testIamPermissions` response).
    """
    wanted = list(BIGQUERY_WRITE_PERMISSIONS)
    granted = set(test_permissions(project, wanted))
    return [f"{perm} on project {project}" for perm in wanted if perm in granted]


def is_timeout_error(dialect: str, exc: Exception) -> bool:
    msg = str(exc).lower()
    if dialect == "sqlite":
        return "interrupted" in msg
    if dialect == "snowflake":
        return "statement reached its statement or warehouse timeout" in msg or "timeout" in msg and "000630" in msg
    return "statement timeout" in msg


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<{len(bytes(value))} bytes>"
    return str(value)  # dates, decimals, UUIDs


class Warehouse:
    def __init__(self, url: str, statement_timeout_ms: int = 5000):
        self.timeout_ms = statement_timeout_ms
        self.engine: Engine = create_engine(url, pool_pre_ping=True)
        self.dialect = self.engine.dialect.name  # "postgresql", "sqlite", ...

        if self.dialect == "sqlite":

            @event.listens_for(self.engine, "connect")
            def _read_only(dbapi_conn, _record):
                dbapi_conn.execute("PRAGMA query_only = ON")

    def check_read_only_role(self) -> list[str]:
        """Snowflake and BigQuery have no read-only session mode, so inspect what the credentials can do.

        Returns a list of write-capable grants (empty means none found). Other dialects return [].
        """
        if self.dialect == "bigquery":
            return self._check_bigquery()
        if self.dialect != "snowflake":
            return []
        with self.engine.connect() as conn:
            role = conn.exec_driver_sql("SELECT CURRENT_ROLE()").scalar()

            def fetch(name: str) -> list[dict]:
                quoted = '"' + name.replace('"', '""') + '"'
                res = conn.exec_driver_sql(f"SHOW GRANTS TO ROLE {quoted}")
                keys = [k.lower() for k in res.keys()]
                return [dict(zip(keys, row, strict=False)) for row in res.fetchall()]

            return find_write_privileges(str(role), fetch)

    def _check_bigquery(self) -> list[str]:
        raw = self.engine.raw_connection()
        try:
            client = raw.driver_connection._client  # google.cloud.bigquery.Client behind the DB-API connection
            project = client.project

            def test(proj: str, perms: list[str]) -> list[str]:
                url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{proj}:testIamPermissions"
                resp = client._http.post(url, json={"permissions": perms})
                resp.raise_for_status()
                return list(resp.json().get("permissions", []))

            return find_bigquery_write_permissions(project, test)
        finally:
            raw.close()

    @property
    def sqlglot_dialect(self) -> str:
        return {"postgresql": "postgres"}.get(self.dialect, self.dialect)

    # ---- metadata -----------------------------------------------------------

    def list_tables(self, allowed_schemas: frozenset[str] | None = None) -> list[dict]:
        insp = inspect(self.engine)
        if self.dialect == "sqlite":
            schemas = [None]
        else:
            schemas = [s for s in insp.get_schema_names() if s not in ("information_schema", "pg_catalog", "pg_toast")]
            if allowed_schemas is not None:
                schemas = [s for s in schemas if s.lower() in allowed_schemas]

        out = []
        for schema in schemas:
            for name in insp.get_table_names(schema=schema):
                out.append({"schema": schema, "table": name, "kind": "table"})
            for name in insp.get_view_names(schema=schema):
                out.append({"schema": schema, "table": name, "kind": "view"})
        return out

    def describe_table(self, table: str, schema: str | None = None) -> dict:
        insp = inspect(self.engine)
        if not insp.has_table(table, schema=schema) and table not in insp.get_view_names(schema=schema):
            raise LookupError(f"Table {schema + '.' if schema else ''}{table} not found.")
        columns = [
            {"name": c["name"], "type": str(c["type"]), "nullable": c.get("nullable", True)}
            for c in insp.get_columns(table, schema=schema)
        ]
        pk = insp.get_pk_constraint(table, schema=schema).get("constrained_columns", [])
        fks = [
            {
                "columns": fk["constrained_columns"],
                "references": f"{fk['referred_table']}({', '.join(fk['referred_columns'])})",
            }
            for fk in insp.get_foreign_keys(table, schema=schema)
        ]
        return {"schema": schema, "table": table, "columns": columns, "primary_key": pk, "foreign_keys": fks}

    # ---- queries ------------------------------------------------------------

    def estimate(self, sql: str) -> PlanEstimate | None:
        """Planner cost estimate without executing the query. PostgreSQL only; None elsewhere."""
        if self.dialect != "postgresql":
            return None
        with self.engine.connect() as conn:
            try:
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET LOCAL statement_timeout = {int(self.timeout_ms)}")
                raw = conn.execute(text("EXPLAIN (FORMAT JSON) " + sql)).scalar()
                return parse_pg_plan(raw)
            finally:
                conn.rollback()

    def run(self, sql: str, max_rows: int) -> QueryResult:
        started = time.perf_counter()
        with self.engine.connect() as conn:
            for stmt in session_statements(self.dialect, self.timeout_ms):
                conn.exec_driver_sql(stmt)
            if self.dialect == "sqlite":
                deadline = started + self.timeout_ms / 1000
                raw = conn.connection.driver_connection
                raw.set_progress_handler(lambda: 1 if time.perf_counter() > deadline else 0, 10_000)

            try:
                result = conn.execute(text(sql))
                columns = list(result.keys())
                fetched = result.fetchmany(max_rows + 1)
            except Exception as exc:
                if is_timeout_error(self.dialect, exc):
                    raise QueryTimeout(f"Query exceeded {self.timeout_ms} ms and was stopped.") from None
                raise
            finally:
                if self.dialect == "sqlite":
                    conn.connection.driver_connection.set_progress_handler(None, 0)
                conn.rollback()

        truncated = len(fetched) > max_rows
        rows = [[_jsonable(v) for v in row] for row in fetched[:max_rows]]
        return QueryResult(columns, rows, truncated, round((time.perf_counter() - started) * 1000))
