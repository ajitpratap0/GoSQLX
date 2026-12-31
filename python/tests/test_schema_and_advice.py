"""Tests for optimize(), check_schema() and lineage()."""

import pytest

import pygosqlx
from pygosqlx import core

SCHEMA = """
CREATE TABLE users (id INT, name TEXT);
CREATE TABLE orders (id INT, user_id INT, total INT);
"""


def _lib_available() -> bool:
    try:
        core._get_lib_path()
    except OSError:
        return False
    return True


requires_lib = pytest.mark.skipif(
    not _lib_available(), reason="GoSQLX shared library not built"
)

CALLS = {
    "gosqlx_optimize": lambda sql, **kw: pygosqlx.optimize(sql, **kw),
    "gosqlx_check_schema": lambda sql, **kw: pygosqlx.check_schema(sql, SCHEMA, **kw),
    "gosqlx_lineage": lambda sql, **kw: pygosqlx.lineage(sql, SCHEMA, **kw),
}


@requires_lib
def test_optimize():
    result = pygosqlx.optimize("SELECT * FROM users")
    assert result.score < 100
    assert result.complexity == "simple"
    assert result.suggestions[0].rule_id == "OPT-001"
    assert pygosqlx.optimize("").suggestions == []


@requires_lib
def test_check_schema():
    assert pygosqlx.check_schema("SELECT name FROM users", SCHEMA).valid
    result = pygosqlx.check_schema("SELECT age FROM users", SCHEMA)
    assert not result.valid
    assert result.issues[0].severity == "error"
    assert "age" in result.issues[0].message
    mysql = pygosqlx.check_schema(
        "SELECT `a` FROM `t`",
        "CREATE TABLE `t` (`a` INT UNSIGNED) ENGINE=InnoDB",
        dialect="mysql",
    )
    assert mysql.valid


@requires_lib
def test_lineage():
    result = pygosqlx.lineage(
        "SELECT u.name AS who, o.total, 1 AS one "
        "FROM users u JOIN orders o ON o.user_id = u.id",
        SCHEMA,
    )
    assert result.complete
    assert [(o.ordinal, o.name, o.resolved) for o in result.outputs] == [
        (1, "who", True),
        (2, "total", True),
        (3, "one", True),
    ]
    assert [[str(c) for c in o.inputs] for o in result.outputs] == [
        ["default.users.name"],
        ["default.orders.total"],
        [],
    ]
    untraced = pygosqlx.lineage("DELETE FROM users", SCHEMA)
    assert not untraced.complete and untraced.outputs == [] and untraced.issues


@requires_lib
@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS)
def test_errors(call):
    with pytest.raises(pygosqlx.ParseError) as info:
        call("SELEC 1")
    assert info.value.line == 1
    with pytest.raises(pygosqlx.UnsupportedDialectError):
        call("SELECT 1", dialect="nope")
    with pytest.raises(TypeError):
        call(1)


@requires_lib
@pytest.mark.parametrize("func", [pygosqlx.check_schema, pygosqlx.lineage])
@pytest.mark.parametrize("schema", ["", "SELECT 1", "CREATE TABLE ("])
def test_bad_schema(func, schema):
    with pytest.raises(pygosqlx.SchemaError):
        func("SELECT id FROM users", schema)


@pytest.mark.parametrize("name,call", CALLS.items(), ids=CALLS)
def test_older_library(monkeypatch, name, call):
    monkeypatch.setattr(core, "_has_func", lambda _: False)
    with pytest.raises(pygosqlx.GoSQLXError, match=f"{name} not available"):
        call("SELECT 1")
