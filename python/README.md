# PyGoSQLX

Python bindings for [GoSQLX](https://github.com/ajitpratap0/GoSQLX) -- a SQL parser written in Go. Parses, validates, formats, and analyzes SQL statements through a shared library (ctypes FFI).

## Installation

```bash
pip install pygosqlx
```

Prebuilt wheels bundle the native `libgosqlx` library, so no Go toolchain is
needed. pygosqlx is versioned in lockstep with GoSQLX: each GoSQLX release
(starting with 1.16.0) publishes the matching pygosqlx version, whose wheels
bundle the library built from that release.

Wheels are available for Python 3.10-3.14 on:

| Platform | Architectures | Wheel tag |
|---|---|---|
| Linux (glibc) | x86_64, aarch64 | `manylinux_2_17` (manylinux2014; glibc 2.17+, built on manylinux_2_28) |
| macOS 13+ | x86_64, arm64 | `macosx_13_0` |
| Windows | AMD64 | `win_amd64` |

There are no wheels for musl-based Linux (Alpine) or 32-bit platforms. On
those, pip falls back to the source distribution, which fails to build without
the native library; see [Building from source](#building-from-source).

### Building from source

Requires a Go toolchain matching the repository's `go.mod` (Go 1.27+) with cgo
enabled (a C compiler on `PATH`).

```bash
git clone https://github.com/ajitpratap0/GoSQLX.git
cd GoSQLX/pkg/cbinding
./build.sh          # writes python/pygosqlx/lib/libgosqlx.{so,dylib}
cd ../../python
pip install .       # or: pip install -e ".[dev]" for development
```

`build.sh` compiles the Go code into a shared library (`libgosqlx.so` on
Linux, `libgosqlx.dylib` on macOS, `libgosqlx.dll` on Windows via MSYS2/MinGW)
and places it in `python/pygosqlx/lib/`, where `pip install .` bundles it. Use
`OUTPUT_DIR=/path/to/output ./build.sh` to write it elsewhere.

Building a wheel without the library fails on purpose, so `pip install` on a
platform with no prebuilt wheel (for example musl or 32-bit Linux) stops with
an error instead of installing a package that cannot load. To install without
a bundled library and supply one at runtime instead, set
`PYGOSQLX_ALLOW_MISSING_LIB=1` for the install and point `GOSQLX_LIB_PATH` at
the library:

```bash
PYGOSQLX_ALLOW_MISSING_LIB=1 pip install pygosqlx
export GOSQLX_LIB_PATH=/path/to/libgosqlx.so
```

## Using pygosqlx with multiple processes

The Go runtime inside the shared library does not survive `fork()`. In a child
forked after the parent has called pygosqlx, every call raises `GoSQLXError`.
Importing pygosqlx does not load the library, so a child forked before the first
call works.

`fork` is the default `multiprocessing` start method on Linux for Python
3.10-3.13. Use `spawn` instead:

```python
import multiprocessing
from concurrent.futures import ProcessPoolExecutor

import pygosqlx

if __name__ == "__main__":
    pygosqlx.validate("SELECT 1")  # the parent uses the library
    spawn = multiprocessing.get_context("spawn")
    with spawn.Pool(2) as pool:
        print(pool.map(pygosqlx.validate, ["SELECT 1", "SELEC 1"]))  # [True, False]
    with ProcessPoolExecutor(2, mp_context=spawn) as executor:
        print(list(executor.map(pygosqlx.validate, ["SELECT 1"])))  # [True]
```

This also applies to servers that fork workers, such as Gunicorn with
`--preload`: do not call pygosqlx before the workers are forked.

## Quick Start

```python
import pygosqlx

# Parse SQL - raises ParseError on invalid SQL
result = pygosqlx.parse("SELECT id, name FROM users WHERE active = true")
print(result.statement_count)  # 1
print(result.statement_types)  # ['SELECT']

# Validate SQL syntax
is_valid = pygosqlx.validate("SELECT * FROM users")
print(is_valid)  # True

is_valid = pygosqlx.validate("SELEC * FORM users")
print(is_valid)  # False

# Validate with detailed error info
detail = pygosqlx.validate_detailed("SELEC * FORM users")
if not detail.valid:
    print(detail.error)        # Error message
    print(detail.error_line)   # Line number
    print(detail.error_column) # Column number

# Format SQL
formatted = pygosqlx.format("select id,name from users where id=1")
print(formatted)

# Extract table names
tables = pygosqlx.extract_tables(
    "SELECT u.name, o.total FROM users u JOIN orders o ON u.id = o.user_id"
)
print(tables)  # ['orders', 'users']

# Extract column names
columns = pygosqlx.extract_columns("SELECT id, name, email FROM users")
print(columns)  # ['email', 'id', 'name']

# Extract function calls
functions = pygosqlx.extract_functions(
    "SELECT COUNT(*), AVG(price) FROM orders"
)
print(functions)  # ['AVG', 'COUNT']

# Extract all metadata at once
meta = pygosqlx.extract_metadata(
    "SELECT u.name, COUNT(o.id) FROM users u JOIN orders o ON u.id = o.user_id GROUP BY u.name"
)
print(meta.tables)     # ['orders', 'users']
print(meta.columns)    # ['id', 'name', 'user_id']
print(meta.functions)  # ['COUNT']
# Qualified names available too:
for qn in meta.tables_qualified:
    print(f"{qn.schema}.{qn.name}" if qn.schema else qn.name)
# orders
# users
```

The `extract_*` functions return each name once, sorted.

### Dialects

Every parsing function takes an optional keyword-only `dialect=` argument.
Without it (or with `dialect=None`) the default parser is used, exactly as in
earlier releases.

```python
print(pygosqlx.dialects())
# ['generic', 'postgresql', 'mysql', 'mariadb', 'sqlserver', 'oracle',
#  'sqlite', 'snowflake', 'bigquery', 'redshift', 'clickhouse', 'duckdb']

sql = "SELECT TOP 5 [id] FROM [dbo].[users]"
pygosqlx.validate(sql)                       # False - not generic SQL
pygosqlx.validate(sql, dialect="sqlserver")  # True
pygosqlx.extract_tables(sql, dialect="sqlserver")  # ['dbo.users']
pygosqlx.format("SELECT `id` FROM `users`", dialect="mysql")

# Names are case-insensitive and common aliases are accepted
pygosqlx.validate("SELECT 1", dialect="Postgres")  # same as "postgresql"

# An unknown dialect raises UnsupportedDialectError (also a ValueError)
pygosqlx.parse("SELECT 1", dialect="mysq")
```

The accepted aliases are `postgres` and `pg` (PostgreSQL), `mssql`, `tsql`,
`sql-server` and `sql_server` (SQL Server), `plsql` and `pl/sql` (Oracle),
`sqlite3`, `ch` (ClickHouse), `bq` (BigQuery), and `ansi` and `standard`
(generic).

### Linting

`lint()` runs the same rules as the `gosqlx lint` CLI command. The default core
profile has ten style rules (L001-L010: whitespace, indentation, line length,
column alignment, keyword case, comma placement, aliasing). `profile="full"`
runs all 30 (L001-L030), adding safety, performance and naming checks. SQL that does not parse is still linted by the text and
token rules, and `parse_error` is set. `result.passed` is the CLI's exit code as
a boolean: false for a parse error or an error-severity violation; warnings and
info do not fail.

```python
result = pygosqlx.lint("select id from users  ", max_line_length=100)
for v in result.violations:
    print(v.rule, v.severity, v.line, v.column, v.message)
# L001 warning 1 21 Line has trailing whitespace
# L010 info 1 21 Multiple consecutive spaces found
# L007 warning 1 1 Keyword 'select' should be uppercase: 'SELECT'
# ...
print(result.is_clean, result.violation_count)
# False 4
print(result.passed, result.warning_count, result.info_count)
# True 3 1

result = pygosqlx.lint("DELETE FROM users", profile="full")
print(result.violations[0].rule, result.passed)
# L011 False
```

### Security scanning

`security_scan()` looks for SQL injection patterns (tautologies, comment
bypasses, stacked queries, UNION injection, time-based and out-of-band
techniques, dangerous functions). The scan works on the raw text, so payloads
that are not valid SQL are scanned too.

```python
scan = pygosqlx.security_scan("SELECT * FROM users WHERE id = 1 OR 1=1 --")
print(scan.is_clean, scan.has_critical)  # False True
for f in scan.findings:
    print(f.severity, f.pattern, f.description)
```

### Optimizer advice

`optimize()` runs the rules of `gosqlx optimize`. They read the SQL only, not
your database.

```python
result = pygosqlx.optimize("SELECT * FROM users")
print(result.score, result.complexity)
for s in result.suggestions:
    print(s.rule_id, s.severity, s.message)
```

### Schema check and column lineage

Both take the schema as `CREATE TABLE` statements in the same dialect.

```python
schema = """
CREATE TABLE users (id INT, name TEXT);
CREATE TABLE orders (id INT, user_id INT, total INT);
"""

result = pygosqlx.check_schema("SELECT age FROM users", schema)
print(result.valid, result.issues[0].message)

trace = pygosqlx.lineage(
    "SELECT u.name AS who, o.total FROM users u JOIN orders o ON o.user_id = u.id",
    schema,
)
for column in trace.outputs:
    print(column.name, [str(c) for c in column.inputs])
# who ['default.users.name']
# total ['default.orders.total']
```

`lineage()` follows `WITH` queries, subqueries, `UNION` and wildcards. Columns
that only choose rows, as in `WHERE` and `ON`, are not listed. It can't trace
every query, so check `complete`, or `resolved` of an output, before you use
`inputs`; `issues` says what stopped it.

### Transpiling

```python
pygosqlx.transpile(
    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)", "mysql", "postgresql"
)
# 'CREATE TABLE t (id SERIAL PRIMARY KEY)'
```

Most rewrites depend on the construct and the target dialect, so they apply to
any dialect pair:

```python
pygosqlx.transpile("SELECT NOW() FROM t LIMIT 5", "mysql", "sqlserver")
# 'SELECT TOP 5 GETDATE() FROM t'
```

MySQL to PostgreSQL, PostgreSQL to MySQL and PostgreSQL to SQLite have some
extra rules. A construct known to have no safe equivalent in the target raises
`TranspileError`. Coverage is best-effort, and a function that is not in the
rewrite tables is copied unchanged. See
[semantic rewrites](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/CLI_GUIDE.md#semantic-rewrites).

### Library compatibility

The functions and the `dialect=` argument added in 1.16.0 need a shared
library built from a matching GoSQLX checkout. With an older library, calls
without `dialect=` keep working, while `dialect=`, `lint()`,
`security_scan()`, `transpile()` and `dialects()` raise `GoSQLXError` asking
you to rebuild the library. `optimize()`, `check_schema()` and `lineage()` need
1.21.0 in the same way.

`check_schema()` does not notice a name in the wrong letter case, or a wrong source
column in `INSERT ... SELECT` and `UPDATE ... SET`. An ambiguous column is a
warning, so `valid` stays true: read `issues` too.

### Error Handling

```python
from pygosqlx import parse, validate, extract_tables
from pygosqlx.exceptions import ParseError, FormatError, GoSQLXError

# parse() raises ParseError on invalid SQL
try:
    result = parse("SELECT * FORM users")
except ParseError as e:
    print(f"Error: {e.message}")
    print(f"At line {e.line}, column {e.column}")

# validate() returns False for invalid SQL. It still raises for an unknown
# dialect (UnsupportedDialectError) or a bad argument (TypeError, ValueError).
if not validate("BAD SQL"):
    print("Invalid SQL")

# extract_*() functions raise ParseError on invalid SQL
try:
    tables = extract_tables("NOT VALID SQL")
except ParseError as e:
    print(f"Parse error: {e}")

# All exceptions inherit from GoSQLXError
try:
    parse("???")
except GoSQLXError as e:
    print(f"Caught: {e}")
```

## API Reference

| Function | Returns | Description |
|---|---|---|
| `parse(sql, *, dialect=None)` | `ParseResult` | Parse SQL; raises `ParseError` on failure |
| `validate(sql, *, dialect=None)` | `bool` | Check if SQL is syntactically valid |
| `validate_detailed(sql, *, dialect=None)` | `ValidationResult` | Validate with error line/column details |
| `format(sql, *, dialect=None)` | `str` | Format/pretty-print a SQL statement; blank input returns `""` and comment-only input is returned unchanged |
| `extract_tables(sql, *, dialect=None)` | `list[str]` | Extract all table names |
| `extract_columns(sql, *, dialect=None)` | `list[str]` | Extract all column names |
| `extract_functions(sql, *, dialect=None)` | `list[str]` | Extract all function calls |
| `extract_metadata(sql, *, dialect=None)` | `Metadata` | Extract tables, columns, functions, and qualified names |
| `lint(sql, *, dialect=None, max_line_length=None, profile=None)` | `LintResult` | Lint with the `gosqlx lint` rules: L001-L010, or all 30 with `profile="full"`; `max_line_length` defaults to 100 |
| `security_scan(sql)` | `SecurityScanResult` | Scan for SQL injection patterns |
| `optimize(sql, *, dialect=None)` | `OptimizationResult` | Optimizer advice; raises `ParseError` on failure |
| `check_schema(sql, schema, *, dialect=None)` | `SchemaCheckResult` | Check tables and columns against `CREATE TABLE` statements |
| `lineage(sql, schema, *, dialect=None)` | `LineageResult` | Table columns behind each result column of a `SELECT` |
| `transpile(sql, from_dialect, to_dialect)` | `str` | Convert SQL between dialects (`""` for input with no statements); raises `TranspileError` on failure |
| `dialects()` | `list[str]` | Names accepted by every `dialect` argument |
| `version()` | `str` | Get the GoSQLX library version |

`dialect` is one of the names returned by `dialects()` or one of their
aliases (see [Dialects](#dialects)), in any letter case; an unknown name raises
`UnsupportedDialectError`.

### Data Types

| Type | Fields |
|---|---|
| `ParseResult` | `statement_count: int`, `statement_types: list[str]` (statement kinds such as `SELECT`, `UNION`, `VALUES`, `ALTER`, `CREATE_SEQUENCE`, `BEGIN_TRY`; `OTHER` only for a statement with no kind) |
| `ValidationResult` | `valid: bool`, `error: str?`, `error_line: int?`, `error_column: int?` |
| `Metadata` | `tables`, `columns`, `functions`, `tables_qualified`, `columns_qualified` |
| `QualifiedName` | `name: str`, `schema: str`, `table: str` |
| `LintResult` | `violations: list[LintViolation]`, `parse_error: str`, `verdict: Optional[bool]` (the library's `passed`); properties `violation_count`, `is_clean`, `error_count`, `warning_count`, `info_count`, `passed` (the `gosqlx lint` exit code: false for a parse error or an error-severity violation) |
| `LintViolation` | `rule`, `rule_name`, `severity`, `message`, `line`, `column`, `suggestion`, `can_auto_fix` |
| `SecurityScanResult` | `findings: list[SecurityFinding]`, `total_count`, `critical_count`, `high_count`, `medium_count`, `low_count`; properties `is_clean`, `has_critical`, `has_high` |
| `SecurityFinding` | `severity`, `pattern`, `description`, `risk`, `line: int?`, `column: int?`, `sql`, `suggestion` |
| `OptimizationResult` | `score: int`, `complexity: str`, `suggestions: list[Suggestion]` |
| `Suggestion` | `rule_id`, `severity`, `message`, `detail`, `line`, `column`, `suggested_sql` |
| `SchemaCheckResult` | `valid: bool`, `issues: list[SchemaIssue]` |
| `SchemaIssue` | `severity`, `message`, `suggestion`, `line`, `column` |
| `LineageResult` | `complete: bool`, `outputs: list[LineageOutput]`, `issues: list[SchemaIssue]` |
| `LineageOutput` | `ordinal: int`, `name: str`, `resolved: bool`, `inputs: list[QualifiedName]` |

### Exceptions

| Exception | Base | When |
|---|---|---|
| `GoSQLXError` | `Exception` | Base for all PyGoSQLX errors; also raised for library problems, such as a call in a [forked child](#using-pygosqlx-with-multiple-processes) |
| `ParseError` | `GoSQLXError` | SQL parsing fails |
| `FormatError` | `GoSQLXError` | SQL formatting fails |
| `ValidationError` | `GoSQLXError` | SQL validation fails |
| `SchemaError` | `GoSQLXError` | The `schema` argument is invalid or holds no `CREATE TABLE` |
| `TranspileError` | `GoSQLXError` | `transpile()` cannot parse or rewrite the SQL |
| `UnsupportedDialectError` | `GoSQLXError`, `ValueError` | A `dialect` argument is not a supported dialect (`code` is `E4002`) |

All exceptions have `message`, `code`, `line`, and `column` attributes.

Invalid SQL arguments are rejected before they reach the library: a value that
is not a `str` raises `TypeError`, and a string with an embedded NUL character
or a lone surrogate raises `ValueError`.

### Changes in 1.21.0

- Error messages no longer show passwords and keys written in the SQL.
- A call in a process forked after the library was first used raises
  `GoSQLXError` instead of hanging. Start workers with the `spawn` method, or
  make the first call after forking.
- `transpile` raises an error for more statements that the target would reject
  or read differently, and names every problem it finds. It keeps comments.
- New functions: `optimize()` returns optimizer advice, `check_schema()` checks
  tables and columns against `CREATE TABLE` statements, and `lineage()` finds the
  table columns behind each result column.
- `lint(sql, profile="full")` runs all 30 rules. The default stays the ten style
  rules.
- `dialect="duckdb"` works everywhere except in `transpile`.
- With `dialect="mysql"` or `"mariadb"`, `$$text$$` is a syntax error, as it is
  in those databases.

### Changes in 1.20.0

- With `dialect="sqlserver"`, `extract_*` and `lint` see the queries and
  expressions inside `IF`, `WHILE`, `DECLARE`, `SET @v`, `PRINT`, `RETURN`,
  `THROW`, `RAISERROR`, `WAITFOR` and `EXEC` statements.
- `format` keeps the quotes of a name that contains a dot, such as `s."a.b"`,
  in every statement.

### Changes in 1.19.0

- `statement_types` names statement kinds (`UNION`, `VALUES`, `ALTER`,
  `CREATE_SEQUENCE`, `BEGIN_TRY`, ...) where it used to say `OTHER`.
- `dialect` arguments are case-insensitive and accept aliases such as
  `postgres`, `pg`, `mssql` and `tsql`.
- Non-`str` SQL raises `TypeError`; an embedded NUL or a lone surrogate raises
  `ValueError`.
- `extract_*` and `lint` see the statements inside SQL Server `BEGIN ... END`
  and `BEGIN TRY ... END CATCH` blocks (with `dialect="sqlserver"`).
- `lint` results carry `error_count`, `warning_count`, `info_count`, `passed`
  and `parse_error`; empty, comment-only and `;` input is valid with zero
  statements.
- Building from source needs Go 1.27 or later.

## Platform Support

| Platform | Library | Prebuilt wheel | From source |
|---|---|---|---|
| Linux x86_64, aarch64 (glibc) | `.so` | Yes (glibc 2.17+) | Yes |
| macOS x86_64, arm64 | `.dylib` | Yes (macOS 13+) | Yes |
| Windows AMD64 | `.dll` | Yes | Yes (MSYS2/MinGW) |
| Other (musl, 32-bit, ...) | - | No | Where Go supports `-buildmode=c-shared` |

## Performance

Parsing runs in compiled Go code. Each call also pays for crossing ctypes and
for decoding the JSON result in Python, so time it with your own SQL.
`python benchmarks/bench_core.py` (in the repository's `python/` directory)
reports per-call latency for three fixed queries on your machine.

## Development

### Running tests

```bash
cd python
pytest -v                    # All tests
pytest tests/test_types.py   # Type/exception tests (no shared library needed)
pytest tests/test_integration.py  # Integration tests (requires shared library)
pytest --cov=pygosqlx        # With coverage
```

To run the suite against an installed wheel instead of the checkout (as the
release CI does):

```bash
pip install pygosqlx pytest   # or a locally built wheel
cd /tmp && PYGOSQLX_TEST_INSTALLED=1 python -m pytest --import-mode=importlib /path/to/GoSQLX/python/tests
```

### Releasing

Wheels for every supported platform and an sdist are built and tested by
`.github/workflows/pygosqlx-release.yml` on each pull request that touches
`python/` or `pkg/`. Pushing the GoSQLX release tag `vX.Y.Z` publishes them to
PyPI through Trusted Publishing, so bump `pyproject.toml` and `__version__`
in the release PR. Python-only follow-ups use a `pygosqlx-vX.Y.Z.postN` tag.
Either tag must match `pyproject.toml` and point at a commit on `main`; tag
pushes are the only path to PyPI. A manual dispatch
can publish a dry run to TestPyPI. See the workflow header for the one-time PyPI setup.

### Project structure

```
python/
  pygosqlx/
    __init__.py       # Package entry point, public API
    core.py           # ctypes bindings to the Go shared library
    exceptions.py     # Custom exception hierarchy
    py.typed          # PEP 561 type hint marker
    lib/              # Shared library output directory (built artifacts)
  tests/
    test_types.py                  # Type and exception tests (no shared library needed)
    test_package_version.py        # Version metadata consistency
    test_integration.py            # Integration tests with shared library
    test_dialect_and_analysis.py   # dialect=, lint, security_scan, transpile, dialects
    test_installed_wheel.py        # Installed-wheel checks (PYGOSQLX_TEST_INSTALLED=1)
    test_fork.py                   # Calls in forked processes
  scripts/
    install-go-linux.sh  # Pinned, checksum-verified Go install for manylinux CI
  pyproject.toml      # Package metadata and build config
  setup.py            # Shim that tags wheels per platform (no metadata)
```

## License

Apache-2.0. See the [LICENSE](https://github.com/ajitpratap0/GoSQLX/blob/main/LICENSE) file.
