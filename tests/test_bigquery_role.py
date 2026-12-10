from warehouse_mcp.db import BIGQUERY_WRITE_PERMISSIONS, Warehouse, find_bigquery_write_permissions


def test_viewer_has_no_write_permissions():
    calls = []

    def test(project, perms):
        calls.append((project, perms))
        return []

    assert find_bigquery_write_permissions("proj", test) == []
    assert calls == [("proj", list(BIGQUERY_WRITE_PERMISSIONS))]


def test_granted_write_permissions_are_reported():
    def test(project, perms):
        return ["bigquery.tables.updateData", "bigquery.tables.create", "bigquery.jobs.create"]

    assert find_bigquery_write_permissions("proj", test) == [
        "bigquery.tables.create on project proj",
        "bigquery.tables.updateData on project proj",
    ]


def test_sqlite_check_still_noop():
    assert Warehouse("sqlite://").check_read_only_role() == []
