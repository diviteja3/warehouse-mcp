from warehouse_mcp.db import find_write_privileges


def grants(table):
    return lambda role: table.get(role, [])


def test_select_only_role_is_clean():
    g = {"AGENT": [{"privilege": "SELECT", "granted_on": "TABLE", "name": "DB.S.T"}]}
    assert find_write_privileges("AGENT", grants(g)) == []


def test_direct_write_grant_found():
    g = {"AGENT": [{"privilege": "INSERT", "granted_on": "TABLE", "name": "DB.S.T"}]}
    assert find_write_privileges("AGENT", grants(g)) == ["INSERT on TABLE DB.S.T (via role AGENT)"]


def test_inherited_role_is_walked_and_cycles_terminate():
    g = {
        "AGENT": [{"privilege": "USAGE", "granted_on": "ROLE", "name": "LOADER"}],
        "LOADER": [
            {"privilege": "USAGE", "granted_on": "ROLE", "name": "AGENT"},
            {"privilege": "OWNERSHIP", "granted_on": "TABLE", "name": "DB.S.T"},
        ],
    }
    assert find_write_privileges("AGENT", grants(g)) == ["OWNERSHIP on TABLE DB.S.T (via role LOADER)"]


def test_non_snowflake_check_is_noop():
    from warehouse_mcp.db import Warehouse

    assert Warehouse("sqlite://").check_read_only_role() == []
