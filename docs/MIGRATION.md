# Migration Guide

## v1.20.0 → v1.21.0 (2027-01-01)

**`Transpile` refuses more statements, and some CLI, editor, lint, security scan and fingerprint behavior changes.** In the Go API, `ast.SelectExtras.RowsExamined` and `Procedure` moved, and SQL Server procedures and functions have their own statement types. The minimum Go version stays 1.27.5. The [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **Fewer silently wrong translations**: `transpile` rewrites or refuses statements it used to copy although the target reads them differently or rejects them. Examples are `STDDEV`, bare `NUMERIC`, `GREATEST` with `NULL`, `REGEXP_REPLACE`, date casts to SQLite, and quoted names for BigQuery.
- **Every problem at once**: `transpile` lists all constructs the target cannot express, with their positions, and keeps your comments.
- **More SQL translates**: dates, upserts, `QUALIFY`, `DISTINCT ON`, `ROWNUM`, joined `UPDATE` and `DELETE` and many other forms are written for the target. With `--schema`, column types decide how a division is translated.
- **More SQL is understood**: DuckDB is a dialect, bodies of procedures, functions and triggers are parsed, and dbt models and application parameters can be read.
- **Working settings**: `max_file_size`, `format.max_line_length`, the lint `rules`, `GOSQLX_CONFIG`, the Action's `config` input and several VS Code settings were accepted but ignored. They now apply.
- **Security scan**: always-true conditions such as `AND 1 = 1` after another term and `OR NOT FALSE` are reported.

### Breaking changes to act on

`gosqlx transpile`, `gosqlx.Transpile` and `transpiler.Transpile` now return an error for statements v1.20.0 returned output for. There is no option to restore the old output. Run your translations once with v1.21.0, and rewrite or skip each refused statement:

```go
var one *transpiler.UnsupportedConstructError
if errors.As(err, &one) {
    fmt.Println(one.Construct, one.Pos, one.Hint) // the first problem
}
var all *transpiler.UnsupportedConstructsError
if errors.As(err, &all) {
    fmt.Println(all) // every problem, when there is more than one
}
```

Statements the target engine rejects:

| To | Now refused | What to do |
|----|-------------|------------|
| PostgreSQL, MySQL, MariaDB, SQLite, SQL Server, Oracle, ClickHouse | Session `SET`, `SHOW`, `DESCRIBE`, `EXPLAIN` options, `LOCK`, engine-specific `GRANT`/`REVOKE` and DDL, `ALTER TABLE` actions, `IF [NOT] EXISTS`, partial and expression indexes, generated and identity columns, `TRUNCATE` options and materialized views the target lacks | Write the statement for the target by hand |
| the same targets | `MERGE` forms, multi-table `DELETE`, `WITH` before `UPDATE` or `DELETE`, `TABLESAMPLE`, `TRY_CAST`, `KEEP`, `IGNORE NULLS`, `SIMILAR TO`, `WITHIN GROUP`, compound intervals, and functions such as `MEDIAN`, where the target lacks them | Follow the error's `Hint` |
| the same targets | Types the target lacks, such as `ENUM`, `UUID`, `JSONB`, `VARIANT` and `TIMESTAMPTZ`, and functions of one engine, such as ClickHouse's `arrayJoin` and `EXTRACT(EPOCH)`. Names of your own types and functions are still copied | Use the target's type or function |
| SQL Server | `JOIN ... USING`, `NATURAL JOIN`, row values in `IN` or comparisons; `WITH`, or `ORDER BY` without a row limit, inside a subquery | Join with `ON`, compare the columns one by one; move the `WITH` to the top |
| SQL Server | Built-in functions of the source that SQL Server lacks and that have no exact equivalent, such as `LENGTH`, `LPAD`, `MD5`, `JSON_EXTRACT`, `MEDIAN` and `TIMESTAMPDIFF` | Follow the error's `Hint` |
| ClickHouse | `UNIQUE`, `UPDATE ... FROM` | Write the statement for ClickHouse by hand |
| MySQL, MariaDB | `FULL OUTER JOIN`; an `INTERVAL` used as a value | `LEFT JOIN` `UNION ALL` the unmatched right rows; add the interval to a date |
| Oracle | A bare name that Oracle reserves, such as `date` or `level`; `TEXT`; the schema name `public` | Quote the name in the source, in the case the table has; use `VARCHAR(n)`; rename the schema |
| Oracle | A cast to `BOOLEAN`; `MODIFY COLUMN` | `CASE WHEN x <> 0 THEN 1 ELSE 0 END`; Oracle's `MODIFY` with only the parts that change |
| SQL Server, Oracle, Snowflake, Redshift | A MySQL or MariaDB `SERIAL` column | Write `BIGINT NOT NULL AUTO_INCREMENT UNIQUE` in the source |
| PostgreSQL | MySQL and MariaDB `CONVERT` with `CHAR(n)`, `TIME(p)` or `DECIMAL(p, s)`; Oracle `CYCLE` without `USING`; SQLite `UNSIGNED` | Use `CAST` or a plain type |
| SQLite | Unparenthesized `DEFAULT` expressions, `ENUM`, `PERSISTENT` generated columns, qualified `*` in function arguments | Parenthesize, or use `TEXT` with a `CHECK` |
| PostgreSQL, MySQL, MariaDB, SQLite, ClickHouse | Oracle `CHAR(20 BYTE)`; to SQLite also `VARCHAR2(20 BYTE)`, which the others get as `VARCHAR(20)` | Write `CHAR(20)`, or add a `CHECK` constraint |
| PostgreSQL, SQLite, BigQuery | `MEDIAN` to SQLite and BigQuery, and `MEDIAN(x) OVER (...)` to PostgreSQL | Number the rows with `ROW_NUMBER()` and average the middle ones |
| SQLite | A MySQL `SERIAL` column that is not the primary key | Make it the primary key, or fill it in the application |
| BigQuery, Redshift, Snowflake | Column types and casts the target has no type for: `ENUM`, `SET`, `ZEROFILL`, arrays, `INET`, `XML`, a cast to `UNSIGNED` or `JSON`; to BigQuery also `AUTO_INCREMENT`, `IDENTITY` and `SERIAL` | Follow the error's `Hint` |
| Redshift | `ON CONFLICT` | Load a staging table and use `MERGE` |
| Snowflake | MySQL and MariaDB `KEY`, `INDEX`, `FULLTEXT`, `SPATIAL` in `CREATE TABLE`; `NO MINVALUE` in sequences; Oracle `SET UNUSED` | Review the clause, then remove it |
| BigQuery | Quoted names that are empty or hold a dot, backtick, backslash or control character; PostgreSQL `#>`, `#>>`, `#-` | Rename, or write the BigQuery form by hand |
| BigQuery, Redshift | Output the target dialect's parser rejects, such as PostgreSQL `ILIKE` sent to BigQuery | `LOWER(a) LIKE LOWER(...)` |

Statements the target accepts but reads differently:

| From → to | Now refused | What to do |
|-----------|-------------|------------|
| PostgreSQL, SQLite, generic, Oracle `NUMBER` → MySQL, MariaDB, SQL Server, Snowflake, ClickHouse, BigQuery, Redshift | `NUMERIC`, `DECIMAL` or `NUMBER` without a precision, which would drop the decimals | Give the precision and scale: `NUMERIC(18, 4)` |
| Engines that skip `NULL` in `GREATEST`/`LEAST` (PostgreSQL, Redshift, SQL Server, ClickHouse) ↔ engines that return `NULL` | A call with a possibly `NULL` argument that cannot be repeated (subquery, parameter), or with more than 8 arguments | Write the `CASE`, or pass `COALESCE(x, 0)` |
| MySQL, MariaDB → others | `STD`, `STDDEV` or `VARIANCE` quoted, or with a space before the parenthesis | `STDDEV(x)`, or `db.stddev(x)` for your own function |
| MySQL, MariaDB → PostgreSQL, SQLite, SQL Server, Oracle, Snowflake, ClickHouse; Snowflake → these, MySQL, MariaDB | `SYSDATE()`, which is session time in one and UTC in the other | `NOW()` in MySQL; the target's UTC function from Snowflake |
| ClickHouse, Snowflake ↔ others | `CONCAT_WS` of values that may be `NULL` | Pass `COALESCE(x, '')`, or write the call for the target |
| MySQL, MariaDB → others | `SUBSTR(s, 0)` | Write `''`, or the start you meant |
| between engines that read a start below 1 differently | `SUBSTR(s, n)` where `n` may be below 1 and `n` or `s` cannot be written twice, such as `SUBSTR(s, f(n))`; to SQL Server every start that may be below 1, and a call without a length | Use a start that is at least 1, such as `GREATEST(n, 1)`, and give SQL Server a length |
| MySQL, MariaDB → others | `YEAR`, `WEEK`, `DATEDIFF`, `LAST_DAY` and similar calls on a text with a time zone offset | Write the text without the offset |
| MySQL → ClickHouse | A division as the default of an integer column, such as `INT DEFAULT (5/2)` | Write the resulting number |
| between engines | Time zone conversions such as `CONVERT_TZ` and `FROM_TZ`; MySQL `WEEK(d)` without a mode, `YEARWEEK(d)` and `EXTRACT(WEEK FROM d)`; `EXTRACT` of `CENTURY`, `JULIAN`, `TIMEZONE` and the like | Write the target's time zone function; use `WEEK(d, 3)` for ISO weeks |
| any → MySQL, MariaDB | `STDDEV(DISTINCT x)` | Compute it over a `SELECT DISTINCT` subquery |
| Oracle, Snowflake → SQLite | `TRUNC(x)` when `x` may be a date | Write `DATE(x)` for a date, or `TRUNC(x * 1)` for a number |
| PostgreSQL → MariaDB, Redshift, BigQuery, and others | `REGEXP_REPLACE` that replaces one match, uses position or occurrence arguments, or group references the target writes differently | Write the call for the target |
| MySQL ↔ PostgreSQL; SQLite → either | `->` and `->>` with a path where the target takes a key, or the reverse | `d ->> 'a'` in PostgreSQL, `d ->> '$.a'` in MySQL |
| any → ClickHouse | `LEFT JOIN r ... WHERE r.col IS NULL` | Write the query with `SETTINGS join_use_nulls = 1` |
| Oracle, BigQuery → ClickHouse | `INSTR` with a start position | `position(s, x, start)` |
| any → ClickHouse | A correlated subquery that computes with a count, such as `(SELECT COUNT(*) + 1 ...)`, or replaces `NULL` by a value that cannot be repeated | Select the count alone and compute around the subquery |
| any → SQLite | `TIME`, `TIMESTAMP` or `DATETIME` casts that may hold fractional seconds, time zones or non-ISO text | Cast an ISO literal with whole seconds, cast to `DATE`, or compare the text |
| SQL Server → any other | `TIMESTAMP` and `ROWVERSION` columns | A binary column that a trigger updates |
| any → SQL Server | Timestamp precision above 7, Snowflake `TIMESTAMP` without a precision, casts to `TIMESTAMP WITH TIME ZONE` without an offset | Give a precision of 7 or less, or an offset |
| Oracle → PostgreSQL, SQL Server, Snowflake and other timestamp targets | `+` and `-` on a cast to `DATE` | The target's date functions |
| MySQL, MariaDB ↔ others | `UPDATE` where a `SET` value reads a column assigned earlier (`SET a = b, b = a`) | Reorder, or compute the values in a joined subquery |
| SQL Server → Oracle, ClickHouse | `UPDATE` or `DELETE` with a join that the target cannot write, such as an `UPDATE` whose join may match several rows | Use a source that gives at most one row, or filter with `WHERE EXISTS (...)` |
| MySQL, MariaDB, ClickHouse → SQL Server | `ISNULL(x)` | `CASE WHEN x IS NULL THEN 1 ELSE 0 END` |
| MySQL, MariaDB → SQLite | `TRIM(... FROM ...)` except the default space or one literal character on a string literal, `NULL` or `CAST(value AS CHAR)` | `TRIM(BOTH ' ' FROM CAST(name AS CHAR))` for text |
| PostgreSQL, Oracle, Snowflake, ClickHouse → BigQuery | Two names in one statement that differ only in letter case | Rename one of them |
| SQLite → PostgreSQL | `ORDER BY` a name that can bind to an unaliased `CASE` or `IIF` through its `ELSE` column, or an unqualified alias after `*` or `t.*` | Qualify the sort key, alias the result, or list the columns |

Outside `transpile`:

- [ ] **MySQL and MariaDB parsing**: `$$text$$` is a syntax error; both engines have no such string. Write `'text'`, and put a name that holds `$` between backticks. JavaScript routine bodies (`AS $$ ... $$`) still parse.
- [ ] **Python and `fork()`**: a `pygosqlx` call in a process forked after the library was first used raises `GoSQLXError`; it used to hang. Start workers with `multiprocessing.get_context("spawn")`, or make the first call after forking.
- [ ] **Incomplete clauses** are syntax errors. v1.20.0 accepted the statement and dropped the clause: `CREATE VIEW ... WITH` without `CHECK OPTION`, `CREATE` or `REFRESH MATERIALIZED VIEW ... WITH` without `DATA`, `ON DELETE` or `ON UPDATE` without an action, and an empty SQL Server hint list `WITH ()`. Complete the clause or remove it.
- [ ] **SQL Server procedures and functions in Go**: `CREATE` and `ALTER` of `PROCEDURE` and `FUNCTION`, `BREAK` and `CONTINUE` parse to `*ast.CreateRoutineStatement`, `*ast.BreakStatement` and `*ast.ContinueStatement` instead of `*ast.UtilityStatement`. Match the new types; their `Text` field holds the source, and `ast.StatementKind` returns the same kind as before. A definition whose header cannot be typed is still a `*ast.UtilityStatement`.
- [ ] **SQL Server bodies without `BEGIN ... END`**: a procedure or trigger body runs to `GO` or the end of the input, as on the server. `CREATE PROC p AS SELECT 1; SELECT 2` is one statement; the parser and `SplitStatements` returned two. Put `GO` before a statement that follows such a definition.
- [ ] **`ast.SelectExtras.RowsExamined` and `Procedure`** moved to `SelectExtras.MySQL`, in Go and in the AST JSON. Set them through `SelectStatement.EnsureMySQL()`, and check that `Extras` and `Extras.MySQL` are not nil before you read them.
- [ ] **`gosqlx parse`** accepts only one of `--ast`, `--tokens` and `--tree`. Two together are an error; one was ignored before. Run it once for each view.
- [ ] **Line width defaults in Go**: `gosqlx.DefaultFormatOptions().SingleLineLimit` and `ast.ReadableStyle().LineWidth` are `0` instead of `80`, because the limit now has an effect. Set the field to get wrapped lines. The ignored `FormatterOptions.AlignColumns` of `cmd/gosqlx/cmd` is gone.
- [ ] **Go literals and comparisons**: several exported structs have new fields, for example `ast.UtilityStatement`, `ast.SelectInto`, `ast.ReturnStatement`, `ast.BinaryExtras`, `ast.FunctionExtras` and `transpiler.UnsupportedConstructError`. Name the fields in literals of them. `ast.IsPredicateExpression` values can no longer be compared with `==`.

### Behavior changes

- [ ] **Security scan**: an always-true term after `AND` (`WHERE id = 1 AND 1 = 1`), or between `OR` and `AND`, is a MEDIUM `TAUTOLOGY` finding, so `IsClean()` is false and `gosqlx lint --security` fails on it. `WHERE 1=1 AND ...` is still not reported. If your ORM adds such terms, use `HasHighOrAbove()` or `NewScannerWithSeverity(security.SeverityHigh)`.
- [ ] **`GOSQLX_CONFIG`** is read, and a missing or invalid file is an error. The Action's `config` input takes effect through it: the file's dialect, strict mode and format style now apply. Remove the input to keep the old result.
- [ ] **`gosqlx format` breaks long lines** when `.gosqlx.yml` sets `format.max_line_length`. Files that an earlier `gosqlx config init` wrote hold `80`, so `format --check` can fail on files that passed. Set `0` to keep the old output, or run `gosqlx format -i` once. Without the setting the output is unchanged.
- [ ] **Lint settings**: `gosqlx lint`, `gosqlx action` and the editors apply `rules`, `ignore` and `default_severity` from `.gosqlx.yml`, which v1.20.0 ignored with a warning. Check that they say what you want.
  - A parameter value the rule cannot use, such as `max_length: wide`, is an error.
  - In `pkg/linter/config`, `params` take effect, and an unknown key is in `Config.Warnings` instead of an error from `Load`.
  - The `RULES` setting of `gosqlx action` accepts L011-L030.
- [ ] **Automatic lint fixes**: `gosqlx lint --auto-fix` also aligns columns (L006) and moves commas (L008), and with `--profile full` it rewrites `OR` chains as `IN` (L021). Set `enabled: false` for a rule to keep it out of the fixes.
- [ ] **`gosqlx analyze`** with a focus flag, or with an `analyze.*` key set to `false`, leaves the other parts out of the scores and of the JSON and YAML output. Pass `--all` to get every field.
- [ ] **`validate --strict`** (and `validate.strict_mode`) also fails on statements GoSQLX keeps as written in a form it does not know, such as `LOAD DATA nonsense`, and on the code of a PostgreSQL `DO $$ ... $$` block that it could not parse. A correct but rare option can be reported too. Without `--strict` it is only a note.
  - The same statements appear in `AST.UncheckedStatements()`, JSON `unchecked_statements` and SARIF (rule `sql-unchecked-statement`). The new `UncheckedStatement.Procedural` field tells them from procedural code.
  - A routine whose whole body is parsed is no longer counted, so `--strict` accepts it.
- [ ] **Routine bodies**: `gosqlx analyze`, the `Extract*` functions and lint rules such as L016 (`SELECT *`) now report on the bodies of SQL Server, PL/pgSQL, PL/SQL, MySQL and MariaDB procedures, functions and triggers. `gosqlx format` lays out SQL Server definitions; it kept their text before. Scripts with such bodies take longer to parse.
- [ ] **`SHOW`** in a form the dialect does not have, such as `SHOW TABLES nonsense`, parses to `*ast.UtilityStatement` instead of `*ast.ShowStatement`.
- [ ] **Redshift** reads `MINUS` as a set operator and `#name` as one table name. `MINUS` is no longer taken as an alias.
- [ ] **`schema.LoadCatalogFromDDL`** leaves `Catalog.DefaultSchema` empty when the DDL has several schemas and neither `USE` nor a table without a schema; it picked one at random before. Set `DefaultSchema` if your queries name tables without a schema.
- [ ] **`gosqlx format -i` with inline SQL** is an error. It ignored `-i` before.
- [ ] **Fingerprints**: with the SQL Server dialect, `- @@ name` normalizes to `-@@name`. Recompute stored fingerprints of statements written that way. Fingerprints of some statements that hold a password change too, because more passwords are redacted (also in 1.20.1). Others are unchanged.
- [ ] **Passwords in old output**: v1.20.0 and earlier could show a password written in the SQL in error messages, lint reports, the language server log and OpenTelemetry spans. Look through stored ones and change any password you find.
- [ ] **OpenTelemetry**: `db.statement` holds the normalized SQL, and is left out for SQL with double quotes unless you use `InstrumentedParseWithDialect`.
- [ ] **`linter.FileResult`** has a new unexported field: name the fields in composite literals.
- [ ] **`max_file_size`**: the CLI applies `validate.security.max_file_size` from `.gosqlx.yml` to every SQL file it reads. v1.20.0 accepted it and always used 10 MB.
  - `0` means 10 MB. The setting can lower the limit, not raise it. A negative value is an error.
  - `highlight`, `transpile`, `optimize`, `watch` and `action` load `.gosqlx.yml` when they read files, so an invalid configuration file is an error for them too.
  - `lint -r` and `action` reject files over the limit before reading them.
  - `lint --security` fails when it cannot read a file again for the scan.
- [ ] **JSON errors**: `gosqlx validate` and `gosqlx parse` fill in `code`, and `type` follows it, so a few errors change from `tokenization` to `parsing`.
- [ ] **More SQL translates**: many statements v1.20.0 refused or copied are now written in the target's form. See [Common forms](CLI_GUIDE.md#common-forms). Code that relied on an error for them now gets SQL.
- [ ] **Transpile errors**: output that the target's parser rejects fails with `transpile: rewrite:` and a position in your SQL. It used to fail with `transpile: verify:` and the `Output` field set to true, which no longer happens. `Cause` is set only when the construct could not be named.
- [ ] **Transpile output**: comments are kept, and many constructs are written in the target's spelling. Update snapshots.
  - Optimizer hints and MySQL executable comments become plain comments for another dialect.
  - A bare `DECIMAL` gets the source's default precision: MySQL `DECIMAL` becomes `DECIMAL(10,0)` in PostgreSQL.
  - SQL Server gets T-SQL functions: `CEIL` becomes `CEILING`, and the one-argument `log(x)` of PostgreSQL and SQLite becomes `LOG10(x)`.
  - `CONCAT(a, b)` keeps the source's `NULL` result: from MySQL to PostgreSQL it becomes `a || b`, and from PostgreSQL to MySQL its arguments are wrapped in `COALESCE`.
  - `GREATEST`, `LEAST` and `REGEXP_REPLACE` keep the source's `NULL` handling and number of replacements.
  - From MySQL and MariaDB to PostgreSQL, only `TINYINT(1)` becomes `BOOLEAN`; a plain `TINYINT` becomes `SMALLINT`. Declare flags as `TINYINT(1)` or `BOOLEAN`.
  - PostgreSQL and Oracle `TIMESTAMP` and SQL Server `DATETIME2` columns become `DATETIME(6)` for MySQL and MariaDB, which keeps the fractional seconds.
  - To Redshift, `SERIAL` becomes `GENERATED BY DEFAULT AS IDENTITY (1,1)`, which accepts explicit values, and `TEXT` becomes `VARCHAR(MAX)`.
  - To PostgreSQL, MySQL `SERIAL` and unsigned `AUTO_INCREMENT` columns become `BIGSERIAL`; v1.20.0 wrote `SERIAL`, which is too narrow. Widen tables you created from that output, and the columns that refer to them: `ALTER TABLE t ALTER COLUMN a TYPE BIGINT` and `ALTER SEQUENCE t_a_seq AS BIGINT`. `MEDIAN(x)` becomes `PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x)`.
  - `ON CONFLICT` and `ON DUPLICATE KEY UPDATE` become the target's upsert or a `MERGE`.
  - `N'...'` becomes `'...'` outside SQL Server and Oracle.
- [ ] **`gosqlx-mcp`** exits with an error on an unknown argument. It used to ignore it and start the HTTP server, so check your MCP client's configuration for misspelled arguments. `--help` and `--version` are new.
- [ ] **Lint rule L021** (`OR` instead of `IN`) reports each `OR` chain once, so its counts drop. Update lint baselines.
- [ ] **GitHub Action annotations** keep spaces and other special characters in file names, so they point to the right file.
- [ ] **`CONNECT BY`** is read and written before `GROUP BY`, as Oracle requires.
- [ ] **VS Code settings that were ignored now work**: `gosqlx.validation.enable`, `gosqlx.format.indentSize`, `gosqlx.format.uppercaseKeywords` and `gosqlx.performance.collectMetrics`. If you had set `validation.enable` to `false`, diagnostics now disappear.

### Optional new features

- All 30 lint rules: `gosqlx lint --profile full`, `lint-profile: full` in the Action, `profile` in MCP `lint_sql`. Editors need `gosqlx.lintProfile` (`core` or `full`); the default `off` checks syntax only.
- `schema.ValidateQueryScoped`, `schema.TraceSelectLineage`, `schema.TraceSelectDependencies`, `schema.TraceNestedSelectDependencies` and `schema.TraceColumnLineage`.
- Ignore comments: `-- gosqlx:ignore L016` silences one finding. See [Linting Rules](LINTING_RULES.md#ignore-comments).
- `gosqlx transpile --schema FILE` and `gosqlx.TranspileWithOptions` use the source's `CREATE TABLE` statements.
- `--dialect duckdb` for everything except `transpile`.
- `--params` reads application parameters such as `?`, `:name` and `%s`; `--jinja` reads dbt models.
- `gosqlx format --max-line N`.
- Go to definition, find references and rename for tables, views, aliases and CTEs in editors.
- Python: `optimize()`, `check_schema()`, `lineage()` and `lint(sql, profile="full")`.
- The `gosqlx` command as a download for Linux, macOS and Windows in each GitHub release.
- `gosqlx review` and `pkg/review` (experimental): compare query snapshots before a rollout, check Go scan destinations and preview column renames, all offline.

### Known limits of `gosqlx format`

These forms fail with an error, from GoSQLX or from the database, and were the same in v1.20.0. They do not change what a query means. Keep such statements out of `format -i`.

| Dialect | Form |
|---------|------|
| PostgreSQL | `a ~~ b` is written `a ~ ~b`, which the server rejects: write `LIKE`. Geometric operators such as `?-` are not read |
| Snowflake | `FROM @stage/in/ WHERE ...`: give the stage an alias |
| ClickHouse | The quoted names `projection` and `top` lose their quotes, which the server needs. `t AS stream` and `t AS shuffle` lose their `AS`, which the server needs: use another alias. `SHOW COLUMNS FROM` a table with a dot in its name is refused |
| SQL Server | `srv...t` is written with empty quoted parts: write out the database and schema |

### Other known limits

- `Normalize` and `Fingerprint` read the SQL after a lone carriage return (an old Mac line ending) as part of a `--` comment in PostgreSQL, Redshift and DuckDB. This is the same in v1.20.0.
- `gosqlx lint --security -o file` leaves the security findings out of the file. The exit code is right. Redirect the output to a file instead. This is the same in v1.20.0.
- The new schema check does not notice a name in the wrong letter case, or a wrong source column in `INSERT ... SELECT` and `UPDATE ... SET`. An ambiguous column is a warning in Go, Python and npm, and broken in `gosqlx review`.

### Companion release versions

| Component | v1.20.0 | v1.21.0 |
|-----------|---------|---------|
| Minimum Go | 1.27.5 | 1.27.5 |
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.20.0 | **1.21.0** |
| CLI | 1.20.0 | **1.21.0** |
| MCP server (`server.json`) | 1.20.0 | **1.21.0** |
| LSP and MCP `serverInfo.version` (follows `gosqlx.Version`) | 1.20.0 | **1.21.0** |
| VS Code extension and Claude Code plugin | 1.20.0 | **1.21.0** |
| C binding (`libgosqlx`, version from `gosqlx.Version`) | 1.20.0 | **1.21.0** |
| Python bindings (`pygosqlx`, `python/pyproject.toml`) | 1.20.0 | **1.21.0** |
| Integrations (`integrations/gorm`, `integrations/opentelemetry`) | require 1.20.0 | updated to **1.21.0** after the tag |

## v1.19.0 → v1.20.0 (2026-12-25)

**Typed SQL Server statements, and quoted names that contain dots**: exported function signatures are unchanged apart from additions. SQL Server `IF`, `WHILE`, `DECLARE`, `SET @v`, `PRINT`, `RETURN`, `THROW`, `RAISERROR`, `WAITFOR` and `EXEC` now parse to typed nodes, so code that type-switches on `*ast.UtilityStatement` or `*ast.SetStatement` for them needs a change. Many AST structs gained fields, so unkeyed composite literals of them no longer compile. The minimum Go version is 1.27.5.

### Why upgrade

- **Typed T-SQL statements**: visitors, `ast.Inspect`, metadata extraction and lint rules see the conditions, bodies, expressions and queries inside these statements. The same SQL is accepted, with the same statement boundaries, security findings, fingerprints and translations to other dialects.
- **Quoted names that contain a dot**: `INSERT INTO s."a.b"`, `CREATE TABLE s."a.b"`, `SELECT "a.b".c`, `FOR UPDATE OF "a.b"` and the like keep their quotes. Earlier releases refused to format some of them and wrote others as a different name.
- **Performance**: tokenizing, parsing, linting, formatting, security scans, LSP completion and transpiling are faster or allocate less. The CLI and MCP server are built with profile-guided optimisation. The [changelog](../CHANGELOG.md) lists the measurements.
- **Fixes**: two formatter and parser panics, dropped Oracle `@link`s on table functions, dropped quotes of `CALL` names, and the `AS` that SQLite requires in `UPDATE t AS a` and `DELETE FROM t AS a`.

### Upgrade checklist

- [ ] **Go 1.27.5**: `go.mod` requires `go 1.27.5` (was 1.27.0). With the default `GOTOOLCHAIN=auto`, older Go 1.27 toolchains download it.
- [ ] **Type switches on SQL Server statements**: handle the typed nodes as well, or use `ast.StatementKind`, which returns the same kind for the typed and the verbatim form. A statement outside the typed grammar still arrives in its old form, so keep the old case.

  ```go
  switch s := stmt.(type) {
  case *ast.SetVariableStatement: // SET @x = 1, new in v1.20.0
      fmt.Println(s.Variable, s.Operator, s.Value)
  case *ast.ExecStatement: // EXEC dbo.p 1, new in v1.20.0
      fmt.Println(s.Module.Name, len(s.Args))
  case *ast.UtilityStatement: // verbatim fallback, and all of these before
      fmt.Println(s.Kind, s.Text)
  }
  ```

- [ ] **Unkeyed composite literals**: name the fields, for example `ast.Identifier{Name: "a"}`. The changelog lists the structs that gained fields.
- [ ] **Formatted SQL Server output**: `format`, the LSP formatter and same-dialect transpile print the typed form (`set @Count+=1` becomes `SET @Count += 1`; an `IF` or `WHILE` body goes on its own line). Expect a one-time diff in formatted files and update snapshots.
- [ ] **New lint findings**: rules now check these statements. For example, L016 reports `SELECT *` in `DECLARE c CURSOR FOR SELECT * FROM t`. L013 no longer reports a `DROP` guarded by `IF OBJECT_ID(...) IS NOT NULL` or `IF EXISTS (...)` that proves the object exists.
- [ ] **`validate --strict`**: typed statements no longer count as unchecked, so some SQL Server files that exited 1 now pass.
- [ ] **Edited trees and the security scanner**: the scanner reads a parsed statement's `Text`. After changing a typed SQL Server node, render the tree and parse it again before scanning.
- [ ] **Qualified table names**: `gosqlx.ExtractTablesQualified` reports `s."a.b"` as schema `s`, table `a.b`.

### Companion release versions

| Component | v1.19.0 | v1.20.0 |
|-----------|---------|---------|
| Minimum Go | 1.27.0 | **1.27.5** |
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.19.0 | **1.20.0** |
| CLI | 1.19.0 | **1.20.0** |
| MCP server (`server.json`) | 1.19.0 | **1.20.0** |
| LSP and MCP `serverInfo.version` (follows `gosqlx.Version`) | 1.19.0 | **1.20.0** |
| VS Code extension and Claude Code plugin | 1.19.0 | **1.20.0** |
| C binding (`libgosqlx`, version from `gosqlx.Version`) | 1.19.0 | **1.20.0**: same exports |
| Python bindings (`pygosqlx`, `python/pyproject.toml`) | 1.19.0 | **1.20.0** |
| Integrations (`integrations/gorm`, `integrations/opentelemetry`) | require 1.19.0 | updated to **1.20.0** after the tag |

## v1.18.2 → v1.19.0 (2026-12-17)

**Go 1.27 required, and typed AST nodes for SQL Server blocks and raw statements**: v1.19.0 needs Go 1.27 or later. Exported function signatures are unchanged apart from additions. Struct fields were added to `ast.InsertDialectFields` (a new first field), `ast.TableOption` and `ast.AlterTableOperation` (a `Pos` field), so unkeyed composite literals of those structs no longer compile. SQL Server `BEGIN ... END` and `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH`, Snowflake `COPY INTO` and `CREATE TASK`, `CREATE TRIGGER`, Oracle materialized view logs and `ALTER ... COMPILE` now parse to new node types instead of `*ast.UtilityStatement`, and metadata extraction and lint now reach into them. `gosqlx lint` exit codes, WASM `gosqlxParse`, JSON escaping, `format` output and the MCP HTTP header limit also change, and `transpile` refuses more constructs that the target engine rejects. Work through the checklist below; the [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **Typed T-SQL blocks**: the statements inside a SQL Server block are parsed as ordinary statements, so visitors, `ast.Inspect` and metadata extraction see them. `IF`, `WHILE`, `DECLARE`, `SET @v`, `PRINT` and `EXEC` inside a block stay verbatim `*ast.UtilityStatement` leaves in this release. Top-level statement boundaries do not change.
- **New procedural AST types**: `BlockStatement`, `TryCatchStatement` and the other nodes listed below, with traversal, SQL rendering and pool release support. Typed `IF` and `WHILE` statements are planned for a later release; in v1.19.0 they stay verbatim.
- **Playground WASM size**: removing the JSON engine saves 11% in isolation, but new grammar, transpile rules and checks increase the complete release to 4,001,447 bytes gzipped, 19% above v1.18.2 with the same Go 1.27.4 toolchain. See the changelog for the measured breakdown.
- **Go 1.27.5 builds**: the `gosqlx-mcp` image, release binaries, Python wheels and the WASM playground are built with Go 1.27.5, which carries upstream security fixes in `net/http`, `mime`, `mime/multipart` and `encoding/json`. Images up to v1.18.1 were built with Go 1.26.9, and v1.18.2 with Go 1.26.12.
- **Fixes**: `Tokenizer.SetLogger` now logs. The tutorial example modules build again against the current API.

### New APIs to adopt

- T-SQL procedural nodes in `pkg/sql/ast`: `StmtSpan`, `BlockStatement`, `TryCatchStatement`, `IfStatement`, `IfBranch`, `WhileStatement`, `DeclareStatement`, `VariableDecl`, `CursorDecl`, `SetVariableStatement`, `PrintStatement`, `ReturnStatement`, `ThrowStatement`, `RaiserrorStatement`, `WaitForStatement`, `ExecStatement`, `ExecArg`, `CursorOpStatement`, `BreakStatement`, `ContinueStatement`, `GotoStatement`, `LabelStatement`, `CreateRoutineStatement` and `RoutineParam`.
- `ast.StatementKind(stmt)`, which returns the leading kind for both the old and the new node types.
- `(*ast.AST).HasOpaqueTSQL()`, which reports whether part of a block could not be typed.
- Typed raw-statement nodes: `ast.CopyIntoStatement` (with `ast.StatementOption`), `ast.CreateTriggerStatement`, `ast.CreateTaskStatement`, `ast.MaterializedViewLogStatement` and `ast.AlterCompileStatement`; `ast.SetSourceText` and `ast.CurrentSourceText`; `ast.Identifier.Pseudo` (`ast.PseudoColumnRownum` for Oracle `ROWNUM`) and `ast.TableReference.Stage` (Snowflake stages). See [the AST reference](api/ast.md#typed-raw-statements).
- Opt-in fingerprint folding: `fingerprint.ModeFolded`, or `gosqlx.WithFingerprintFolding()` for `gosqlx.Normalize` and `gosqlx.Fingerprint`, folds every bind-parameter style to `?` and drops a sign written before a number. Folded fingerprints start with `v3:` (`fingerprint.VersionFolded`); default `v2:` fingerprints do not fold.
- Lint verdict: `linter.CountSeverities`, `SeverityCounts.Fails` and `FileResult.Fails`, and the `error_count`, `warning_count`, `info_count`, `passed` and `parse_error` fields in MCP `lint_sql`, WASM `gosqlxLint`, the C binding's `gosqlx_lint` and `pygosqlx.lint`.
- `formatter.FormatASTSource`, `formatter.RequiresTerminator`, `formatter.TerminatedStatements`, and `ast.ClearSourceSpellings` with `ast.FormatOptions.SourceDialect`.
- `ast.InsertDialectFields.Exec`, the SQL Server `INSERT ... EXEC` source. `Exec` is the first field of the struct, so every field moved one position and an unkeyed composite literal no longer compiles. Switch to keyed fields:

  ```go
  // Does not compile in v1.19.0: Exec is now the first field.
  // f := ast.InsertDialectFields{top, []string{"IGNORE"}, ...}

  f := ast.InsertDialectFields{Modifiers: []string{"IGNORE"}}
  ```

- `ast.TableOption.Pos` and `ast.AlterTableOperation.Pos`, the position of the option's or action's first word. Unkeyed composite literals (`ast.TableOption{"ENGINE", ...}`) no longer compile; name the fields (`ast.TableOption{Name: "ENGINE", ...}`), which `go vet` already asks for.

### Breaking changes to act on

- [ ] **Go 1.27 minimum**: `go.mod` says `go 1.27.0` (previously 1.26.1), and so do the GORM and OpenTelemetry integration modules. Upgrade your toolchain, or stay on v1.18.x if you must build with Go 1.26. Prebuilt macOS binaries need macOS 13 (Ventura) or later, the Go 1.27 platform minimum.
- [ ] **SQL Server blocks are typed**: `BEGIN ... END` parses to `*ast.BlockStatement` and `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` to `*ast.TryCatchStatement`. Before, both were a verbatim `*ast.UtilityStatement` with `Kind` `"BEGIN"`. Code that type-switches on `*ast.UtilityStatement` for these blocks must handle the new types:

  ```go
  tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer)
  if err != nil {
      return err
  }
  for _, stmt := range tree.Statements {
      switch n := stmt.(type) {
      case *ast.BlockStatement:
          fmt.Println("block with", len(n.Body), "statements")
      case *ast.TryCatchStatement:
          fmt.Println("try:", len(n.Try), "catch:", len(n.Catch))
      case *ast.UtilityStatement:
          fmt.Println("utility:", n.Kind)
      }
  }
  ```

  - **Match on kind instead**: `ast.StatementKind(stmt)` returns `BEGIN` for a `BlockStatement` and `BEGIN TRY` for a typed `TryCatchStatement`. A TRY/CATCH that falls back to the verbatim `*ast.UtilityStatement` still reports `BEGIN`, as before, so a check for `"BEGIN"` that also meant TRY/CATCH must look for `"BEGIN TRY"` too and keep matching `"BEGIN"` for the fallback.
  - **Visitors**: `ast.Walk` and `ast.Inspect` now descend into `Body`, `Try` and `Catch`. A visitor that counted or rewrote statements only at the top level now also sees the statements inside blocks, and so does the linter (see Behavior changes). Add a case for the new types, or use `ast.Inspect` to reach nested statements:

    ```go
    ast.Inspect(tree, func(n ast.Node) bool {
        if s, ok := n.(*ast.SelectStatement); ok {
            _ = s // also reached inside BEGIN ... END
        }
        return true
    })
    ```

  - **`Text`**: both new nodes keep the block's source text in `Text`, as `UtilityStatement.Text` did. It is empty in hand-built trees, and `SQL()` does not use it.
  - **Opaque parts**: a statement inside a block that cannot be parsed is kept as a `*ast.UtilityStatement` leaf. A block that cannot be completed falls back to the verbatim form. `tree.HasOpaqueTSQL()` reports whether a `UtilityStatement` occurs below a typed T-SQL statement. Top-level utility statements alone do not count.
  - **Unchanged**: top-level statement boundaries, other dialects and `BEGIN TRAN[SACTION]`. The security scanner scans `Text` as before, so its findings are unchanged. Nothing that parsed in v1.18.x is rejected.
  - **Depth fallback**: blocks nested past the parser's depth limit (100), or holding a statement that reaches it, still parse. The blocks within the limit are typed, and the innermost block that reaches it is kept verbatim, which `HasOpaqueTSQL` reports. Nothing that parsed before is rejected.
- [ ] **Raw statements are typed**: Snowflake `COPY INTO` and `CREATE TASK`, `CREATE TRIGGER` (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite), Oracle `CREATE`/`DROP MATERIALIZED VIEW LOG` and `ALTER PACKAGE | PROCEDURE | FUNCTION | TRIGGER | TYPE ... COMPILE` now parse to `*ast.CopyIntoStatement`, `*ast.CreateTaskStatement`, `*ast.CreateTriggerStatement`, `*ast.MaterializedViewLogStatement` and `*ast.AlterCompileStatement` instead of `*ast.UtilityStatement`. Acceptance and statement boundaries are unchanged, and a statement outside the typed grammar is still a `UtilityStatement`.
  - **Match on kind**: `ast.StatementKind(stmt)` returns the same kinds as before (`COPY`, `CREATE TASK`, `CREATE TRIGGER`, `CREATE MATERIALIZED VIEW LOG`, `ALTER PACKAGE`, ...) for both forms, so a switch on the kind needs no change:

    ```go
    switch ast.StatementKind(stmt) {
    case "COPY", "CREATE TRIGGER", "CREATE TASK":
        // matches the typed node and the verbatim fallback alike
    }
    ```

  - **`Text`**: the source text that `UtilityStatement.Text` held is in the new nodes' `Text`; `SQL()` renders their fields.
  - **JSON**: `gosqlx parse -f json` and other AST JSON name the new types (`"type": "CopyIntoStatement"`, `"CreateTriggerStatement"`, ...) instead of `"UtilityStatement"`, with the new nodes' fields. Consumers that key on `"UtilityStatement"` for these statements should key on the new type names or the statement kind.
- [ ] **`gosqlx lint` exit codes** are the same for files, inline SQL and stdin: error-severity violations (such as L002) and syntax errors exit 1, warnings exit 1 only with `--fail-on-warn`, and info violations (L005, L006, L008, L010) never fail. A file with only warnings or info used to exit 1 and now exits 0. CI jobs that relied on warnings failing `gosqlx lint <file>` must add `--fail-on-warn`:

  ```sh
  gosqlx lint --fail-on-warn -r ./sql
  ```

- [ ] **GitHub Action `lint: true` fails the build**: the lint step now runs `gosqlx lint` on each file and fails at the `severity` input, which it used to ignore (it ran an advisory analysis with `gosqlx analyze` that never failed the build). With the default `severity: warning` the step passes `--fail-on-warn`, so workflows with `lint: true` now fail on warnings as well as errors. To keep failing only on error-severity violations and syntax errors, set `severity: error`; to report lint failures without failing the build, set `fail-on-error: false`. The `rules` input is ignored (`gosqlx lint` always runs L001-L010) and a non-empty value logs a warning. If you pin `gosqlx-version` to v1.18.2 or earlier, that CLI's `gosqlx lint` exits 1 on any violation in a file, so `severity: error` still fails on warnings. See [ACTION_README.md](../ACTION_README.md).

  ```yaml
  - uses: ajitpratap0/GoSQLX@v1
    with:
      files: '**/*.sql'
      lint: true
      severity: error   # fail on errors only; the default, warning, also fails on warnings
  ```

- [ ] **WASM `gosqlxParse`**: with no version argument it now returns AST JSON v1, and any version other than 1 is rejected with an error. The legacy indented output is removed. Callers that read the legacy shape must read v1: compact, with a `node_type` on each node and zero-valued fields omitted. An omitted field means the zero value. Change the call and the reader together:

  ```js
  // v1.18.x: the legacy shape was the default, v1 was opt-in.
  // const legacy = JSON.parse(gosqlxParse(sql, dialect));

  // v1.19.0: v1 is the default. Passing 1 is optional.
  const doc = JSON.parse(gosqlxParse(sql, dialect, 1));
  // doc.version === 1; each node has node_type, e.g. "SelectStatement"
  ```

  Remove any `gosqlxParse(sql, dialect, 0)` call; only `1` or no argument is accepted.
- [ ] **WASM response formatting**: `format`, `transpile`, `lint`, `validate` and `analyze` return compact JSON instead of indented JSON. Their fields are unchanged. Code that parses the response with `JSON.parse` needs no change; code that matches on whitespace does.

### Behavior changes to check

- [ ] **Lint verdict**: lint results from MCP `lint_sql`, WASM `gosqlxLint`, the C binding and `pygosqlx.lint` carry `error_count`, `warning_count`, `info_count` and `passed` (the `gosqlx lint` exit rule as a boolean), and `lint_sql`, `gosqlx_lint` and `LintResult` report `parse_error` for SQL that does not parse instead of an empty violation list. The playground runs L001-L030, so its `passed` can be false where the CLI passes (for example L011).
- [ ] **Formatting keeps source spellings**: `format` and `SQL()` write SQL as it was written instead of a canonical spelling, so formatting keeps the fingerprint. `x::int` stays `x::int` (was `CAST(x AS int)`), MySQL `LIMIT 5, 10` and `OFFSET ... LIMIT` keep their order, string aliases keep their quotes, and parentheses around a whole query stay. Rendering for another dialect (`transpile`) still writes standard forms. Regenerate golden files; `ast.ClearSourceSpellings` switches a tree back to the standard forms.
- [ ] **Formatting costs more time**: `FormatWithDialect` (and so `gosqlx format`, the LSP formatter and MCP `format_sql`) is slower than in v1.18.2, because it keeps source spellings and case and lays out procedural and verbatim statements from their source: about +18% for SQL Server, +12-13% for MySQL and Snowflake, +9-11% for PostgreSQL, MariaDB, SQLite and ClickHouse, and 7% faster for Oracle (+9% geometric mean, interleaved A/B on an Apple M4). Memory per call is back to about v1.18.2 (-0.4% bytes geometric mean, the same or fewer allocations). Re-check latency budgets for services that format SQL on a hot path; parsing, validation and linting are not affected. Figures are in the [CHANGELOG](../CHANGELOG.md) Performance section.
- [ ] **Formatter layout and `MERGE` terminator**: opaque procedure, function, trigger and block bodies keep their source line breaks, and typed T-SQL blocks print one statement per line. With the SQL Server dialect a `MERGE` always ends with `;`; in other dialects a `MERGE` that ends output holding more than one statement keeps its `;`. MySQL/MariaDB statements that hold an executable comment are returned exactly as written. Formatting now applies to the typed raw statements (trigger and task bodies, `COPY INTO` queries) too.
- [ ] **Transpile refuses more constructs** with `*transpiler.UnsupportedConstructError` instead of copying SQL the target rejects: grouping forms the target does not run (`ROLLUP`, `CUBE`, `GROUPING SETS`, `GROUPING()` per target; `WITH ROLLUP`/`WITH CUBE` are rewritten to `ROLLUP(...)`/`CUBE(...)` where that is valid), `LAG`/`LEAD` with a non-NULL default to MariaDB and Redshift, Oracle-only `ALTER VIEW` actions, Snowflake `COPY INTO` and `CREATE TASK`, Oracle materialized view logs and `ALTER ... COMPILE` for other targets, a derived table without an alias for MySQL, MariaDB and SQL Server, one-engine DDL options, prepared statements, procedural units and bind parameters the target cannot bind, `VALUES` in positions the target rejects, and every SQL Server `::` for other targets. `transpile` also rewrites SQL both dialects accept but evaluate differently (NULL ordering, date arithmetic, `CAST`, division, string aggregates); the rest is listed in "Semantic differences transpile does not translate" in [CLI_GUIDE.md](CLI_GUIDE.md). Check transpile pipelines for new errors.
- [ ] **Empty transpile input**: input with no statements (empty, whitespace, comments or only `;`) transpiles to empty output and succeeds in `gosqlx.Transpile`, `transpiler.Transpile`, `gosqlx transpile`, WASM, the C binding and `pygosqlx.transpile`; it used to fail with E2005 or `no SQL provided`.
- [ ] **Metadata and lint for typed raw statements**: `ExtractTables`, `ExtractColumns`, `ExtractMetadata` and `gosqlx analyze` report the table of a trigger or materialized view log, the tables of `COPY INTO`, and the tables and columns inside trigger and task bodies; lint rules see the queries inside them. A Snowflake stage (`@stage`) is no longer reported as a table.

- [ ] **Metadata extraction** (`gosqlx.ExtractMetadata`, `ExtractTables`, `ExtractColumns`, `ExtractFunctions`, and so `gosqlx analyze`, the MCP `analyze` and `extract` tools and the C binding) now includes the tables, columns and functions used inside SQL Server `BEGIN ... END` and `TRY ... CATCH` blocks. They were returned empty before. `BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END` now reports tables `t1`, `t2` and `t3`. Update tests and dashboards that expected empty results for such batches. Security findings are unchanged.
- [ ] **Linter**: the AST rules check the statements inside SQL Server blocks as they do at top level, so blocks can report findings they did not before. `BEGIN UPDATE t SET a = 1 END` now reports L012 (UPDATE without WHERE), and L011, L013, L016 and L017 apply to DELETE, DROP and SELECT inside blocks. Update lint baselines for SQL Server procedure code.
- [ ] **`gosqlx format`, the LSP formatter and transpile** print SQL Server blocks from the typed nodes, and end each statement inside a block with `;`. `BEGIN TRY UPDATE a SET x = 1 UPDATE b SET y = 2 END TRY ...` becomes `BEGIN TRY UPDATE a SET x = 1; UPDATE b SET y = 2; END TRY ...`. The output is valid T-SQL with the same meaning. Regenerate golden files that contain SQL Server blocks.
- [ ] **JSON output** from the CLI (`parse`, `validate`, `-f json`, SARIF), the MCP server and the LSP server writes the replacement character for invalid UTF-8 in a string as the raw character U+FFFD instead of the escape `\ufffd`. This comes from Go 1.27's `encoding/json`, which runs on the v2 engine by default. The decoded strings are identical and all other bytes are unchanged. Byte-for-byte comparisons of output that held invalid UTF-8 need new expected values. The LSP server still accepts messages with invalid UTF-8 (replaced with U+FFFD) or duplicate keys (the last one wins).
- [ ] **MCP HTTP server**: `gosqlx-mcp` and `mcp.Server.Start` accept at most 64 header values per request, down from the `net/http` default of 500. A request over the limit gets `431 Request Header Fields Too Large` before authentication or rate limiting runs. MCP clients and reverse proxies send far fewer headers than that. If a proxy adds many headers, trim them upstream.
- [ ] **`Tokenizer.SetLogger`**: the logger now persists across `Tokenize` and `Reset` calls, like the dialect, and `PutTokenizer` clears it. Code that set a logger and saw no output now gets log lines.
- [ ] **Builds and CI**: if you copy the project's CI, container or Action setup, note that they move to Go 1.27, golangci-lint v2.15.0 and the `golang:1.27.5-alpine3.24` builder image. The pinned benchmark toolchain `PERF_GO_VERSION` is 1.27.5, and the arm64 allocation baseline was re-recorded with it, covering 82 benchmarks (previously 26).

### Companion release versions

| Component | v1.18.2 | v1.19.0 |
|-----------|---------|---------|
| Minimum Go | 1.26 | **1.27** (`go 1.27.0`) |
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.18.2 | **1.19.0** |
| CLI | 1.18.2 | **1.19.0** |
| MCP server (`server.json`) | 1.18.2 | **1.19.0** |
| LSP and MCP `serverInfo.version` (follows `gosqlx.Version`) | 1.18.2 | **1.19.0** |
| VS Code extension and Claude Code plugin | 1.18.2 | **1.19.0** |
| C binding (`libgosqlx`, version from `gosqlx.Version`) | 1.18.2 | **1.19.0**: same exports |
| Python bindings (`pygosqlx`, `python/pyproject.toml`) | 1.18.2 | **1.19.0** |
| WASM playground (`gosqlxParse` default output) | legacy AST JSON | **AST JSON v1** |
| Integrations (`integrations/gorm`, `integrations/opentelemetry`) | require 1.18.2, `go 1.27.0` | updated to **1.19.0** after the tag; need Go 1.27 |

## v1.17.0 → v1.18.0 (2026-11-28)

**Source-compatible upgrade**: exported signatures are unchanged apart from additions (new functions, types and struct fields), so code that compiled against v1.17.0 compiles against v1.18.0 unless it builds `dialect.Capabilities`, `ast.InsertDialectFields` or `ast.BinaryExpression` with unkeyed composite literals. Three contracts change (query fingerprints, pool statistics and linter rule resource lifetime) and some error positions and outputs move. Work through the checklist below; the [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **Faster across the board**: against v1.17.0 on the same machine, time per operation is 24% lower on geometric mean over 290 benchmarks, with none more than 5% slower. Parsing is 21-28% faster on the baseline queries, `gosqlx.Lint` 58-62% faster, `ScanSQL` 80% faster and `fingerprint.Fingerprint` 58% faster (1 allocation instead of 84).
- **Parser fixes**: `INSERT INTO t AS u ...` target aliases, `FOR UPDATE ... LIMIT n` (PostgreSQL order), `CREATE OR REPLACE FUNCTION ... AS $$ ... $$` without a dialect, and table functions in FROM and the `<->` operator in the dialect-free parser, so `gosqlx.Lint`, fingerprinting and default LSP diagnostics stop reporting errors on valid PostgreSQL.
- **Fingerprint v2**: a token-stream normal form that groups more queries that differ only in literals, optional keywords (alias `AS`, join `INNER`/`OUTER`, default `ASC`) and repeated IN-list or VALUES rows. Queries that use different alias names still get different fingerprints.

### New APIs to adopt

- `fingerprint.Options`, `fingerprint.Mode` (`ModeTokens`, `ModeLegacy`), `fingerprint.NormalizeWithOptions`, `fingerprint.FingerprintWithOptions`, `fingerprint.VersionOf`, `fingerprint.Version`, `fingerprint.VersionPrefix` and `fingerprint.ErrEmpty`.
- `(*linter.Context).Nodes()` for rules that walk the cached preorder node list.
- `dialect.Capabilities.SupportsTableFunction` and `SupportsDistanceOp`; `ast.InsertDialectFields.TableAlias` / `TableAliasQuote`; `ast.BinaryExpression.Lambda`.
- Callers that build `dialect.Capabilities`, `ast.InsertDialectFields` or `ast.BinaryExpression` with unkeyed composite literals must switch to keyed fields.

### Breaking changes to act on

- [ ] **Fingerprints** are `"v2:"` plus 64 hex characters (67 bytes) and use a different normal form. Widen `CHAR(64)` columns, then recompute stored values or key on both versions while migrating. `fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeLegacy})` reproduces v1.17 values exactly, and `fingerprint.VersionOf` tells them apart.
- [ ] **Pool statistics**: `metrics.GetPoolStats` counts only while metrics are enabled. Call `metrics.Enable()` before the workload you want measured; tests asserting pool balance should enable metrics and restore the previous state in cleanup. `gosqlx stats` in a fresh process prints zeros.
- [ ] **Custom linter rules**: AST nodes, `Context.Nodes()`, token slices and `Word` pointers are borrowed only during `Rule.Check`. Copy the strings and positions you need during `Check`, join any goroutines before returning, and have `Fix` work from its SQL argument and the reported violations.
- [ ] **Claude Code plugin**: the `GOSQLX_MCP_URL` override is gone. For a local or self-hosted server, add `gosqlx-mcp` as its own MCP server.

### Behavior changes to check

- [ ] **Error positions**: errors at the second word of a compound keyword (`BY` of `GROUP BY` / `ORDER BY`, `JOIN` of `LEFT JOIN`, ...) point at that word. Update tests that assert line and column.
- [ ] **Blank input**: `parser.ValidateWithDialect` and `ValidateBytesWithDialect` now return E2005 for empty or ASCII-whitespace-only input (they returned nil in v1.17.0), while the `gosqlx` package (`Validate`, the `Parse` family, `Format`, `Analyze`), the CLI, MCP, LSP, the C binding, `pygosqlx` and the WASM bridge report empty, whitespace-only, comment-only and lone-`;` input as valid with zero statements. Match parser errors with `errors.Is`, not the old "empty input" text.
- [ ] **`DetectDialect`** breaks ties in a fixed order (Oracle, Snowflake, PostgreSQL, MySQL, SQL Server, MariaDB, SQLite) instead of map order.
- [ ] **AST slices** `Columns`, `GroupBy`, `OrderBy` and `FunctionCall.Arguments` have `len == cap`; appending reallocates. Retaining one slice of a released tree keeps its co-allocated block (up to 600 B) alive.
- [ ] **Goroutine stacks**: a goroutine that has parsed keeps a stack of at least 16 KiB (32 KiB on Windows) until it exits or the GC shrinks it.
- [ ] **Dialect acceptance**: the dialect-free parser accepts table functions in FROM and `<->`; `generic` accepts table functions but still rejects `<->`. MySQL, MariaDB and SQLite no longer split `CREATE OR REPLACE ...` headers at `REPLACE`. `GRANT ... TO GROUP by` grantee handling changed per dialect (see the CHANGELOG).
- [ ] **LSP**: document outline ranges use exact statement spans.
- [ ] **Linter L010**: columns on lines with invalid UTF-8 are byte positions.

### Companion release versions

| Component | v1.17.0 | v1.18.0 |
|-----------|---------|---------|
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.17.0 | **1.18.0** |
| CLI, MCP server and LSP `serverInfo.version` | 1.17.0 | **1.18.0** |
| VS Code extension and Claude Code plugin | 1.17.0 | **1.18.0** |
| C binding (`libgosqlx`) | 1.17.0 exports | **1.18.0**: same exports |
| Python bindings (`pygosqlx`) | 1.17.0 | **1.18.0** |
| Integrations (`integrations/gorm`, `integrations/opentelemetry`) | 1.17.0 | updated to **1.18.0** after the tag |

## v1.16.0 → v1.17.0 (2026-10-31)

**Source-compatible upgrade**: exported signatures are unchanged apart from additions, so code that compiled against v1.16.0 compiles against v1.17.0. Parse acceptance, rendered SQL, security findings, transpiler errors and some CLI and LSP behaviour change. Work through the checklist below; the [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **Real-world dialect corpus**: 2,813 production-style statements across all 8 dialects now parse, format, re-parse identically and keep every word (1,327 failures before).
- **Faithful formatting**: `gosqlx.Format`, `gosqlx format`, LSP and C-binding formatting keep comments, optimizer hints, SQL Server `GO` lines, Oracle `/` lines and PostgreSQL `U&"..."` spellings.
- **Security**: `ScanSQL` bypasses through inline comments, quoted dollar tags and input truncation are closed, `Scanner.Scan` walks the whole AST, and the CLI merges both scanners.
- **Robustness**: the LSP server, C exports and transpiler no longer crash on malformed input, very long operator chains or panics, and metadata extraction is linear on nested CTEs.

### New APIs to adopt

- `gosqlx.FormatWithDialect`, `gosqlx.WithComments()`, and the `*Checked` format variants (`gosqlx.FormatASTChecked`, `gosqlx.FormatTreeChecked`, `Tree.FormatChecked`, `formatter.FormatASTChecked` / `FormatStatementChecked` / `FormatExpressionChecked`, `transform.FormatSQLChecked` / `FormatSQLWithDialectChecked`), which return an error for nodes the target dialect cannot render instead of emitting changed SQL.
- `formatter.JoinWithComments`, `formatter.JoinASTWithComments`, `formatter.CommentLayout` and `formatter.ErrUnplaceableComment`.
- `linter.FileResult.TokenizeError`, `ParseError` and `SyntaxError()`.
- `security.MaxScanInputSize` and `security.PatternInputTooLarge`; `dialect.StringEscape`; `tokenizer.IsKeyword`.
- AST: `ast.BatchSeparator` (SQL Server `GO [n]`), `AST.ExecuteSlash` / `ExecuteSlashPositions`, `AST.StatementEnds`, `AST.UnicodeIdentifiers`, identifier `NameQuote` / `QuoteStyle` fields, `LiteralValue.DialectExtras()`, `SelectStatement.Extras` / `DMLTargetFields` and the other fields listed in the CHANGELOG.

### Behavior changes to act on

- [ ] **SQL Server `GO`**: a line holding only `GO [n]` inside a statement is a parse error, and `GO 0` / `GO 1.5` report "invalid GO repeat count". `AST.Statements` now contains `*ast.BatchSeparator` nodes: skip them when counting or indexing statements. Statement counts in `gosqlx analyze` / `parse`, MCP `parse_sql` and the C binding exclude GO.
- [ ] **SQL Server `top`**: unquoted `top` is rejected as a table, target or alias name. Write `[top]`.
- [ ] **Numeric lexing** is per dialect: `1_000`, `0b101`, `1x` and similar forms are one literal or an error instead of a number plus an alias. See the table in the CHANGELOG.
- [ ] **MySQL / MariaDB**: `#` starts a line comment; `:=` assigns only to user variables.
- [ ] **Statement boundaries**: outside SQL Server, a utility statement (`SET`, `GRANT`, `COPY`, `VACUUM`, ...) followed by another statement without `;` is an error. Utility statements are accepted only in dialects that have them; a parser without a dialect still accepts all of them.
- [ ] **`gosqlx.Lint` / `LintWithDialect`** return an error wrapping `ErrTokenize` or `ErrSyntax` for invalid SQL. Check `err` instead of treating an empty result as clean.
- [ ] **Formatting** keeps comments, hints, Oracle `/` lines and `U&"..."` spellings; input whose hints cannot be placed returns `formatter.ErrUnplaceableComment`. Regenerate golden files.
- [ ] **Fingerprints** keep identifier quoting. Recompute stored fingerprints.
- [ ] **`ScanSQL`** reports more findings (comment-obfuscated keywords, tautology checks over the whole input) and always adds a CRITICAL `INPUT_TOO_LARGE` finding above 10 MiB. `a.id = b.id` is no longer reported as a tautology.
- [ ] **Transpile to SQL Server**: LIMIT / OFFSET on a UNION, INTERSECT or EXCEPT becomes `ORDER BY ... OFFSET ... FETCH`; without ORDER BY it returns an error. Unrepresentable literals and operators, `TOP PERCENT` / `WITH TIES` where the target has no equivalent, and rewrites nested more than 512 levels deep return errors.
- [ ] **LSP**: capabilities use the standard `textDocumentSync` key, so custom clients that read `textDocumentSyncOptions` must switch; unknown methods return `-32601`; `didChange` columns are UTF-16 code units.
- [ ] **CLI**: `gosqlx lint` exits 1 on syntax errors; `analyze --security` and `lint` include `ScanSQL` findings; empty, comment-only and lone-`;` input is valid for `validate`, `parse`, `lint` and `format`; `lint` reads `.gosqlx.yml`; `postgres`, `pg`, `mssql`, `tsql` and `sqlite3` work for every `--dialect`.
- [ ] **C binding**: the ABI is unchanged. A recovered panic returns a JSON `"internal error"` result, and `gosqlx_version()` returns NULL in that case, so handle NULL.

### Companion release versions

| Component | v1.16.0 | v1.17.0 |
|-----------|---------|---------|
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.16.0 | **1.17.0** |
| CLI, MCP server and LSP `serverInfo.version` | 1.16.0 | **1.17.0** |
| VS Code extension and Claude Code plugin | 1.16.0 | **1.17.0** |
| C binding (`libgosqlx`) | 1.16.0 exports | **1.17.0**: same exports, panic-safe |
| Python bindings (`pygosqlx`) | 1.16.0 | **1.17.0** |
| Integrations (`integrations/gorm`, `integrations/opentelemetry`) | 1.16.0 | updated to **1.17.0** after the tag |

## v1.15.0 → v1.16.0 (2026-10-22)

**Source-compatible upgrade**: exported signatures are unchanged apart from additions, so code that compiled against v1.15.0 compiles against v1.16.0. Runtime behaviour does change in several places (token positions, rendered SQL, parse acceptance, CLI refusals, MCP HTTP limits). Read the checklist below before upgrading. The [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **SQL syntax highlighting**: new `pkg/highlight`, `gosqlx.Highlight*`, the `gosqlx highlight` command, LSP semantic tokens and the playground editor all share one dialect-aware classifier. See [HIGHLIGHTING.md](HIGHLIGHTING.md).
- **Dialect-aware LSP**: the configured dialect drives diagnostics, formatting, symbols, completion and hover, and can be changed at runtime with `workspace/didChangeConfiguration`.
- **`gosqlx-mcp` hardening and ChatGPT app support**, plus a Claude Code plugin (`/plugin marketplace add ajitpratap0/GoSQLX`).
- **Performance audit (#566)**: zero-copy token values, linear position tracking and fewer allocations across the tokenizer, parser, AST, linter and LSP.
- **Correctness sweep**: `SQL()`, the formatter and `gosqlx format` round-trip far more constructs, and render-time SQL injection through quoted names is closed.

### New APIs to adopt

- `gosqlx.Highlight`, `gosqlx.HighlightANSI`, `gosqlx.HighlightHTML` and `pkg/highlight` (`Spans`, `ANSI`, `HTML`, `CSS`, `WithDialect`).
- `gosqlx.LintWithDialect(sql, dialect)` and `(*linter.Linter).SetDialect`.
- `parser.WithPipesAsConcat()` / `gosqlx.WithPipesAsConcat()` for MySQL/MariaDB servers running with `PIPES_AS_CONCAT`.
- `Tokenizer.TokenizeString` / `TokenizeStringContext` to tokenize a string without a `[]byte` copy.
- `keywords.DialectNames()`: the 11 dialect names every surface accepts.
- `pkg/mcp`: `NewRateLimitMiddleware`, `Config.TrustedProxyHeader`, `TrustedProxyHops`, `TrustedProxySecretHeader`, `TrustedProxySecret`, `Server.Shutdown`.
- AST additions: `FieldAccessExpression`, `ParenthesizedExpression`, `JoinClause.Using`, `TableReference.SetSubquery`, `TableReference.ColumnAliases`, `TableReference.WithOrdinality`, `BinaryExpression.PipesOr`, `Identifier.Quoted`, `WindowFrame.Exclude`, `WindowSpec.BaseWindow`, `SelectStatement.Settings` and others listed in the CHANGELOG.
- CLI: `gosqlx highlight`, and `--dialect` on `parse`, `format`, `analyze` and `lint`.

### Behavior changes to act on

- [ ] **Token columns**: a tab is now one column (it was four), and a token's `Start` after comments is the token itself. Columns are 1-based byte offsets. If you map `models.Location.Column` back to text, treat it as a byte offset. L006 reports byte columns too.
- [ ] **MySQL/MariaDB `||`**: under `mysql`/`mariadb`, `||` is logical OR. Pass `WithPipesAsConcat()` if your server uses `PIPES_AS_CONCAT`.
- [ ] **Composite field access** `(expr).field` returns E4001 under MySQL, MariaDB, SQL Server, SQLite, Oracle, Snowflake, ClickHouse and Redshift.
- [ ] **Zero-copy token values**: token and AST strings reference the input. `strings.Clone` any value you cache long-term.
- [ ] **Oracle binds**: under the Oracle dialect `:1` and `:name` are placeholders.
- [ ] **Sorted extraction**: `Extract*` and `ExtractMetadata` results are sorted; drop any code that sorted them itself or relied on map order.
- [ ] **`gosqlx format`** renders through `pkg/formatter` and exits non-zero if the result does not re-parse to the same query; `format -i` then leaves the file untouched.
- [ ] **Rendering**: quoted names that need quotes keep them, `NOT EXISTS`, named windows and window frame offsets render correctly, and readable style emits a single trailing `;`. Update golden files that captured the old output.
- [ ] **AST pooling**: `ReleaseAST` no longer pools most expression and statement nodes, and `Children()`/`Walk` return pointers into the parent, so visitor edits now change the tree. Do not use those pointers after `ReleaseAST`.
- [ ] **Limits**: comments count toward `MaxTokens`; unary operators, `NOT` and derived tables count toward `MaxRecursionDepth`; qualified names over 5 parts return E2004.
- [ ] **LSP semantic tokens**: the `identifier` token type is now the standard `variable`. Update editor rules such as Neovim `@lsp.type.identifier`.
- [ ] **Schema loaders**: the PostgreSQL loader needs PostgreSQL 11+. `Index.Columns` excludes INCLUDE columns (now `Index.IncludeColumns`), and tables with no foreign keys carry a nil slice.
- [ ] **LSP `serverInfo.version`** now reports the GoSQLX library version (1.16.0) instead of a hard-coded `1.0.0`. Update any client check that matched `1.0.0`.
- [ ] **CLI version stamping**: release builds can set the `gosqlx --version` string with `-ldflags "-X github.com/ajitpratap0/GoSQLX/cmd/gosqlx/cmd.Version=<version>"`; a plain `go build` keeps the built-in 1.16.0.
- [ ] **C binding `gosqlx_version()`** now returns a newly allocated string on every call. Free each result once with `gosqlx_free` (earlier releases returned a shared pointer, so freeing it twice crashed). Callers that never freed it now leak a few bytes per call.
- [ ] **pygosqlx 1.16.0** (previously 0.2.0; now versioned in lockstep with GoSQLX) requires Python 3.10 or later (3.8 and 3.9 are dropped). An unknown `dialect=` raises `UnsupportedDialectError`, a subclass of both `GoSQLXError` and `ValueError`.
- [ ] **`gosqlx-mcp` behind a proxy**: rate limiting keys on the TCP peer. Set `GOSQLX_MCP_TRUSTED_PROXY_HEADER` (for example `CF-Connecting-IP`) or `GOSQLX_MCP_TRUSTED_PROXY_HOPS`, optionally with the proxy-secret pair, or every client shares one bucket. Tool input errors are now `isError` results, and `indent_size` must be 0 to 16. See [MCP_GUIDE.md](MCP_GUIDE.md).

### Companion release versions

| Component | v1.15.0 | v1.16.0 |
|-----------|---------|---------|
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.15.0 | **1.16.0** |
| CLI (`cmd/gosqlx`, `gosqlx --version`) | 1.14.0 (stale constant) | **1.16.0** |
| MCP server (`cmd/gosqlx-mcp`) | 1.14.0 (stale constant) | **1.16.0** |
| VS Code extension (`ajitpratap0.gosqlx`) | 1.15.0 | **1.16.0** |
| Claude Code plugin (`gosqlx@gosqlx`) | — (new) | **1.16.0** |
| OpenTelemetry integration (`integrations/opentelemetry`) | requires v1.14.0 | updated after the tag |
| GORM integration (`integrations/gorm`) | requires v1.14.0 | updated after the tag |
| LSP `serverInfo.version` (`gosqlx lsp`) | 1.0.0 (hard-coded) | **1.16.0** (library version) |
| C binding (`libgosqlx`) | 1.15.0 exports | **1.16.0**: adds `gosqlx_*_dialect`, `gosqlx_lint`, `gosqlx_security_scan`, `gosqlx_transpile`, `gosqlx_dialects` |
| Python bindings (`pygosqlx`) | 0.2.0 (alpha) | **1.16.0** (alpha), now versioned in lockstep with GoSQLX; Python 3.10+; first PyPI release, published by the `v1.16.0` tag |

---

## v1.14.0 → v1.15.0 (2026-07-30)

**Source-compatible upgrade**: exported signatures are unchanged apart from additions, so code that compiled against v1.14.0 compiles against v1.15.0. Some runtime behavior changed; read the checklist below. The [CHANGELOG](../CHANGELOG.md) has the full list.

### Why upgrade

- **High-level `Tree` API**: `gosqlx.ParseTree` with typed walkers, `Rewrite` and `Clone`, and functional options instead of the `ParseWith*` combinations.
- **ClickHouse at 83/83 of the QA corpus**: `ARRAY JOIN`, scalar CTEs, `CREATE MATERIALIZED VIEW ... ENGINE/TO`, `SAMPLE ... OFFSET` and `LIMIT offset, count`.
- **Oracle gaps closed**: `ROWNUM`/`ROWID`/`LEVEL`/`SYSDATE` pseudo-columns, `PIVOT`/`UNPIVOT` `IN` lists with aliases, and literal backslashes in strings outside MySQL/PostgreSQL.
- **Correctness sweep**: structured parser errors, pool leak fixes, and `Children()` coverage for 14 node types that `Walk`/`Inspect` used to skip.

### New APIs to adopt

- `gosqlx.ParseTree(ctx, sql, opts...)` returning `*Tree`, with `WalkSelects`, `WalkInserts`, `WalkUpdates`, `WalkDeletes`, `WalkCreateTables`, `WalkJoins`, `WalkCTEs`, `WalkFunctionCalls`, `WalkIdentifiers`, `WalkBinaryExpressions`, generic `WalkBy[T]`, `Tree.Rewrite` and `Tree.Clone`.
- Options `WithDialect`, `WithStrict`, `WithTimeout`, `WithRecovery` and `WithMaxBytes`; `ParseReader` / `ParseReaderMultiple`, with `errors.Is(err, gosqlx.ErrTooLarge)` when the `WithMaxBytes` limit is exceeded.
- `FormatTree` / `FormatAST` to format without re-parsing.
- `gosqlx.SplitStatements(sql, dialect)`: dialect-aware script splitting on top-level `;`.
- `gosqlx.Lint(sql)` (all 30 rules), `gosqlx.Analyze(sql)`, and `ErrorCode`, `ErrorLocation` and `ErrorHint` to unwrap structured error details.
- `pkg/sql/dialect`: typed `Dialect` and `Capabilities`, exposed through `Parser.DialectTyped()`, `Parser.Capabilities()` and `Parser.Is<Dialect>()` helpers.
- `pkg/linter/config`: `.gosqlx.yml` linter configuration with rule enable/disable, severity overrides and ignore globs.
- `keywords.Conflicts()`, `ast.UnsupportedStatement` with `AST.HasUnsupportedStatements()`, and `ast.PoolLeakCount()`.

### Behavior changes to act on

- [ ] **Lint findings in nested queries**: fourteen rules now walk the whole AST, so violations inside subqueries and CTEs are reported. Expect more findings.
- [ ] **Structured parser errors**: parser errors are `*errors.Error` values with a code and position, and the legacy `Parse`-family functions wrap the `ErrSyntax`, `ErrTokenize`, `ErrTimeout` and `ErrUnsupportedDialect` sentinels. Match with `errors.Is` / `errors.As` instead of comparing message strings.
- [ ] **Cancellation**: a cancelled context returns `ctx.Err()` directly, so `errors.Is(err, context.Canceled)` works.
- [ ] **`*errors.Error.WithX` methods copy** instead of mutating the receiver. Use the returned value.
- [ ] **`parser.ValidateBytes("")` returns an error**, matching `gosqlx.Validate("")`.
- [ ] **Snowflake stub statements** (`USE`, `COPY INTO`, `PUT`, `GET`, `LIST`, `REMOVE`, `CREATE STAGE/STREAM/TASK/PIPE/...`) are `*ast.UnsupportedStatement`, not `*ast.DescribeStatement`, and the formatter emits `-- UNSUPPORTED: <raw SQL>` for them. Update type switches.
- [ ] **Metrics error statistics** are counted per error code instead of per `err.Error()` string.

### Deprecations

- `pkg/sql/monitor` is deprecated in favour of `pkg/metrics`.
- `parser.Parse([]token.Token)`, `ParseFromModelTokensWithPositions` and `ConversionResult.PositionMapping` are scheduled for removal in v2.0.

### Companion release versions

| Component | v1.14.0 | v1.15.0 |
|-----------|---------|---------|
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.14.0 | **1.15.0** (the `gosqlx.Version` constant still reads 1.14.0) |
| CLI (`cmd/gosqlx`, `gosqlx --version`) | 1.14.0 | 1.14.0 (stale constant) |
| VS Code extension (`ajitpratap0.gosqlx`) | 1.14.0 | **1.15.0** (version taken from the release tag) |
| OpenTelemetry integration (`integrations/opentelemetry`) | requires v1.14.0 | requires v1.14.0 |
| GORM integration (`integrations/gorm`) | requires v1.14.0 | requires v1.14.0 |

---

## v1.13.0 → v1.14.0 (2026-04-12)

**Drop-in upgrade** — no breaking API changes. Anything that compiled against v1.13.0 will still compile and run identically against v1.14.0.

### Why upgrade

v1.14.0 is the largest dialect-coverage release in the project's history. Headline reasons to upgrade:

- **Dialect-aware formatting** — `transform.FormatSQLWithDialect()` renders SQL in the target dialect's row-limiting syntax (TOP for SQL Server, FETCH FIRST for Oracle, LIMIT everywhere else). Closes #479.
- **Snowflake at 100%** of the QA corpus (87/87) — MATCH_RECOGNIZE, @stage, SAMPLE, QUALIFY, VARIANT paths, time-travel, MINUS, LATERAL FLATTEN, TRY_CAST, IGNORE/RESPECT NULLS, LIKE ANY/ALL, CREATE STAGE/STREAM/TASK/PIPE stubs
- **ClickHouse dialect significantly expanded** (69/83 of the QA corpus, up from 53% in v1.13.0) — nested column types, parametric aggregates, bare-bracket arrays, ORDER BY WITH FILL, CODEC, WITH TOTALS, LIMIT BY, ANY/ALL JOIN, SETTINGS/TTL, INSERT FORMAT, `table`/`partition` as identifiers (#480). Known gaps tracked for v1.15: ARRAY JOIN, named windows, scalar CTE subqueries, materialized views
- **MariaDB dialect** — SEQUENCE DDL, temporal tables, CONNECT BY
- **Live schema introspection** — `gosqlx.LoadSchema()` queries Postgres, MySQL, and SQLite at runtime
- **SQL transpilation** — `gosqlx.Transpile()` converts between MySQL, PostgreSQL, and SQLite
- **30 linter rules** (up from 10) covering safety, performance, and naming
- **CVE-2026-39883** (OpenTelemetry SDK) fixed

### New APIs to adopt

#### Dialect-aware formatting

```go
import (
    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
    "github.com/ajitpratap0/GoSQLX/pkg/transform"
)

tree, _ := gosqlx.ParseWithDialect("SELECT * FROM users u", keywords.DialectPostgreSQL)
stmt := tree.Statements[0]
transform.Apply(stmt, transform.SetLimit(100))

// Dialect-specific output
sqlserver := transform.FormatSQLWithDialect(stmt, keywords.DialectSQLServer)
// -> SELECT TOP 100 * FROM users u

oracle := transform.FormatSQLWithDialect(stmt, keywords.DialectOracle)
// -> SELECT * FROM users u FETCH FIRST 100 ROWS ONLY

postgres := transform.FormatSQLWithDialect(stmt, keywords.DialectPostgreSQL)
// -> SELECT * FROM users u LIMIT 100
```

`transform.FormatSQL(stmt)` (generic, no dialect) continues to work unchanged.

#### SQL transpilation

```go
import (
    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

result, err := gosqlx.Transpile(
    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
    keywords.DialectMySQL,
    keywords.DialectPostgreSQL,
)
// result: "CREATE TABLE t (id SERIAL PRIMARY KEY)"
```

Or from the CLI:

```bash
gosqlx transpile --from postgresql --to sqlite "SELECT id, name FROM users WHERE email ILIKE '%@example.com' LIMIT 10"
# SELECT id, name FROM users WHERE LOWER(email) LIKE LOWER('%@example.com') LIMIT 10
```

Transpilation fails closed: a construct the target cannot express is an error
(`*transpiler.UnsupportedConstructError`, exit status 1 in the CLI) instead of
SQL the target rejects or reads differently. For example, PostgreSQL
`ARRAY[1,2,3]` has no SQLite equivalent:

```bash
gosqlx transpile --from postgresql --to sqlite "SELECT * FROM users WHERE tags = ARRAY[1,2,3]"
# Error: transpile: rewrite: ARRAY[...] constructor is not supported in sqlite and has no safe equivalent (line 1, column 32)
```

SQL that both dialects accept but evaluate differently is rewritten where the
tree proves its meaning (default NULL ordering, date arithmetic, integer
division, MySQL `CAST` types; see
[Semantic rewrites](CLI_GUIDE.md#semantic-rewrites)). The rest (ClickHouse
`LAG`/`LEAD`, division of columns, a `DATE` column plus a number, collation)
is copied unchanged; see
[Semantic differences transpile does not translate](CLI_GUIDE.md#semantic-differences-transpile-does-not-translate).

#### Live schema introspection

```go
import (
    "database/sql"
    "fmt"

    "github.com/ajitpratap0/GoSQLX/pkg/schema/postgres"
)

// db is an open *sql.DB from the PostgreSQL driver you use.
func printTables(db *sql.DB) error {
    schema, err := postgres.NewLoader().Load(db, "public")
    if err != nil {
        return err
    }
    for _, table := range schema.Tables {
        fmt.Printf("%s (%d columns)\n", table.Name, len(table.Columns))
    }
    return nil
}
```

Also available: `pkg/schema/mysql` and `pkg/schema/sqlite`.

#### Query fingerprinting

```go
import "github.com/ajitpratap0/GoSQLX/pkg/fingerprint"

norm, err := fingerprint.Normalize("SELECT * FROM users WHERE id = 123")
// norm: "SELECT * FROM users WHERE id = ?"

hash, err := fingerprint.Fingerprint("SELECT * FROM users WHERE id = 123")
// hash: deterministic SHA-256 of the normalized form
```

Use for query deduplication, caching, or aggregating metrics by query shape.

### New CLI subcommands

```bash
gosqlx transpile --from <dialect> --to <dialect> "<sql>"   # Cross-dialect conversion
gosqlx optimize query.sql                                  # Run OPT-001 through OPT-020 advisor
gosqlx stats                                               # Object pool utilization
gosqlx watch queries/*.sql                                 # Continuous validation on file change
gosqlx action --severity warning --files "queries/*.sql"  # GitHub Actions integration
```

### Behavioral change worth noting

**SQL Server TOP clauses now render.** If you were parsing `SELECT TOP 10 * FROM users` and round-tripping through `formatter.FormatStatement()` (or `transform.FormatSQL()`), the `TOP 10` was being silently dropped from the output. This was a bug. In v1.14.0, parsed `TopClause` values correctly render.

If your code relied on the broken behavior (unlikely — it would have produced queries that returned the wrong row count), you'll now see `TOP N` in formatted output. For dialect-specific control, use `FormatSQLWithDialect()` and it will normalize based on the target.

### Deprecations (carried over from v1.13.0 — no new deprecations)

- `parser.Parse([]token.Token)` — use `ParseFromModelTokens` instead
- `ParseFromModelTokensWithPositions` — consolidated into `ParseFromModelTokens`
- `ConversionResult.PositionMapping` — always nil, will be removed in v2

### Security

- **CVE-2026-39883** (HIGH severity, `go.opentelemetry.io/otel/sdk`): fixed by upgrading to v1.43.0. No action required for consumers — `go get github.com/ajitpratap0/GoSQLX@v1.14.0 && go mod tidy` picks up the fix transitively.

### Companion release versions

| Component | v1.13.0 | v1.14.0 |
|-----------|---------|---------|
| Library (`github.com/ajitpratap0/GoSQLX`) | 1.13.0 | **1.14.0** |
| CLI (`cmd/gosqlx`) | 1.13.0 | **1.14.0** |
| MCP server (`cmd/gosqlx-mcp`) | 1.13.0 | **1.14.0** |
| VS Code extension (`ajitpratap0.gosqlx`) | 1.13.0 | **1.14.0** |
| OpenTelemetry integration (`integrations/opentelemetry`) | v1.13.0 | **v1.14.0** |
| GORM integration (`integrations/gorm`) | v1.13.0 | **v1.14.0** |
| Python bindings (`pygosqlx`) | 0.1.0 (alpha) | **0.2.0 (alpha)** — independent semver track |

---

## v1.9.x → v1.10.0 (2026-03-13)

**Go version requirement changed**: Go 1.23+ is now required (was 1.21+). This is due to the `mark3labs/mcp-go` dependency used by the new MCP server. If you only use the parsing SDK (not the MCP server), Go 1.21+ still works, but `go.mod` declares 1.23.

No breaking API changes. Drop-in upgrade for existing code.

### New: MCP Server
- `pkg/mcp/` - MCP server package with 7 SQL tools
- `cmd/gosqlx-mcp/` - Standalone MCP server binary
- See `docs/MCP_GUIDE.md` for usage

---

## v1.8.0 → v1.9.0 (2026-02-28)

No breaking changes. No API changes. Drop-in upgrade.

### Behavioral changes to be aware of

**`lint` exit codes** (CLI-7):
Previously: exits 0 unless errors present or `--fail-on-warn` set
Now: exits 1 whenever any violation (error, warning, or info) is found
Impact: CI pipelines using `gosqlx lint` as a gate will now correctly fail on warnings

> Superseded in the release after v1.18.2 (#1051): `lint` exits 1 only for error-severity
> violations and syntax errors, and for warnings with `--fail-on-warn`, for files, inline SQL
> and stdin alike. Info never fails the run.

**`E1009` for unterminated block comments** (ERR-1):
Previously: unterminated `/* ... */` emitted `E1002` (generic string error code)
Now: emits `E1009 ErrCodeUnterminatedBlockComment`
Impact: code catching specific error codes for `/*` handling should update to `E1009`

---

## v1.7.0 → v1.8.0


This guide covers breaking changes in GoSQLX v1.8.0 and how to update your code. The primary breaking change is the token type system overhaul (#215) completed across PRs #252, #254, #255, #257, #258, #281, #267, #282, and #283.

## Who Is Affected?

| Usage Pattern | Breaking? | Action Required |
|--------------|-----------|-----------------|
| `gosqlx.Parse()`, `gosqlx.Validate()`, `gosqlx.Format()` | No | None |
| `gosqlx.ParseWithTimeout()`, `gosqlx.ParseBytes()` | No | None |
| CLI tool (`gosqlx validate`, `gosqlx format`, etc.) | No | None |
| `pkg/sql/parser` with `parser.Parse()` | No | None |
| Direct `token.Token` struct field access | **Yes** | See below |
| String-based token constants (`token.SELECT`, etc.) | **Yes** | See below |
| `token.Token.ModelType` field | **Yes** | Renamed to `Type` |
| `ConvertTokensForParser()` function | **Yes** | Removed - use `ParseFromModelTokens()` |

**If you only use the high-level `gosqlx` package or the CLI tool, v1.8.0 is fully backward compatible and no changes are needed.**

## Breaking Change: Token Type System (#215)

### Summary

The legacy string-based `token.Type` system has been completely removed. All token type comparisons now use `models.TokenType` (an integer type) for O(1) performance.

### What Was Removed

1. **`type Type string`** from `pkg/sql/token` - the string-based type definition
2. **`Type` (string) field** from `token.Token` struct - replaced by the renamed `ModelType` → `Type`
3. **All string-based token constants** - `token.SELECT`, `token.FROM`, `token.WHERE`, etc.
4. **`stringTypeToModelType` map** - the bridge between old and new type systems
5. **`normalizeTokens()` function** - no longer needed with unified types
6. **`ConvertTokensForParser()` function** - replaced by `ParseFromModelTokens()`

### Migration Steps

#### Step 1: Update Token Creation

<!-- old API -->
```go
// BEFORE (v1.7.0)
import "github.com/ajitpratap0/GoSQLX/pkg/sql/token"

tok := token.Token{
    Type:      token.SELECT,              // string-based
    ModelType: models.TokenTypeSelect,    // int-based (was secondary)
    Literal:   "SELECT",
}

// AFTER (v1.8.0)
import "github.com/ajitpratap0/GoSQLX/pkg/sql/token"
import "github.com/ajitpratap0/GoSQLX/pkg/models"

tok := token.Token{
    Type:    models.TokenTypeSelect,      // int-based (now primary)
    Literal: "SELECT",
}
```

#### Step 2: Update Token Type Comparisons

<!-- old API -->
```go
// BEFORE (v1.7.0) - string comparison
if tok.Type == token.SELECT {
    // handle SELECT
}

if tok.Type == "SELECT" {
    // also worked
}

// AFTER (v1.8.0) - integer comparison (faster)
if tok.Type == models.TokenTypeSelect {
    // handle SELECT
}
```

#### Step 3: Replace String Constants with models.TokenType

| Old (string) | New (int) |
|-------------|-----------|
| `token.SELECT` | `models.TokenTypeSelect` |
| `token.FROM` | `models.TokenTypeFrom` |
| `token.WHERE` | `models.TokenTypeWhere` |
| `token.INSERT` | `models.TokenTypeInsert` |
| `token.UPDATE` | `models.TokenTypeUpdate` |
| `token.DELETE` | `models.TokenTypeDelete` |
| `token.CREATE` | `models.TokenTypeCreate` |
| `token.ALTER` | `models.TokenTypeAlter` |
| `token.DROP` | `models.TokenTypeDrop` |
| `token.JOIN` | `models.TokenTypeJoin` |
| `token.ON` | `models.TokenTypeOn` |
| `token.AND` | `models.TokenTypeAnd` |
| `token.OR` | `models.TokenTypeOr` |
| `token.NOT` | `models.TokenTypeNot` |
| `token.NULL` | `models.TokenTypeNull` |
| `token.TRUE` | `models.TokenTypeTrue` |
| `token.FALSE` | `models.TokenTypeFalse` |
| `token.AS` | `models.TokenTypeAs` |
| `token.IN` | `models.TokenTypeIn` |
| `token.LIKE` | `models.TokenTypeLike` |
| `token.BETWEEN` | `models.TokenTypeBetween` |
| `token.EXISTS` | `models.TokenTypeExists` |
| `token.CASE` | `models.TokenTypeCase` |
| `token.WHEN` | `models.TokenTypeWhen` |
| `token.THEN` | `models.TokenTypeThen` |
| `token.ELSE` | `models.TokenTypeElse` |
| `token.END` | `models.TokenTypeEnd` |
| `token.ORDER` | `models.TokenTypeOrder` |
| `token.GROUP` | `models.TokenTypeGroup` |
| `token.HAVING` | `models.TokenTypeHaving` |
| `token.LIMIT` | `models.TokenTypeLimit` |
| `token.OFFSET` | `models.TokenTypeOffset` |
| `token.UNION` | `models.TokenTypeUnion` |
| `token.EXCEPT` | `models.TokenTypeExcept` |
| `token.INTERSECT` | `models.TokenTypeIntersect` |

For a complete mapping, see the `models.TokenType` constants in `pkg/models/token.go`.

#### Step 4: Replace ModelType with Type

```go
// BEFORE (v1.7.0)
tokenType := tok.ModelType  // was the int-based secondary field

// AFTER (v1.8.0)
tokenType := tok.Type       // ModelType renamed to Type
```

#### Step 5: Replace ConvertTokensForParser

<!-- old API -->
```go
// BEFORE (v1.7.0)
tokens, _ := tkz.Tokenize([]byte(sql))
converted, _ := parser.ConvertTokensForParser(tokens)
ast, _ := p.Parse(converted)

// AFTER (v1.8.0)
tokens, _ := tkz.Tokenize([]byte(sql))
ast, _ := p.ParseFromModelTokens(tokens)
```

### Using TokenType.String() for Display

The `TokenType.String()` method provides human-readable names for all token types:

```go
tok := token.Token{Type: models.TokenTypeSelect, Literal: "SELECT"}
fmt.Println(tok.Type.String()) // "SELECT"
```

## Other Changes (Non-Breaking)

### New Dialect API

v1.8.0 adds dialect-aware parsing. No migration needed - existing code defaults to PostgreSQL:

```go
// New (optional) - parse with explicit dialect
ast, err := parser.ParseWithDialect(sql, "mysql")
err = parser.ValidateWithDialect(sql, "mysql")
```

### New Transform API

The new `pkg/transform/` package is purely additive:

```go
import "github.com/ajitpratap0/GoSQLX/pkg/transform"

stmt, _ := transform.ParseSQL("SELECT * FROM orders")
transform.AddWhere(stmt, "tenant_id = 42")
```

### New ParseWithRecovery API

For multi-error parsing (useful for IDE integration):

```go
ast, errors := gosqlx.ParseWithRecovery(sql)
// ast may be partial, errors contains all parse errors
```

### Renamed Packages

| Old | New | PR |
|-----|-----|-----|
| `pkg/optimizer/` | `pkg/advisor/` | #261 |

### slog Replaces DebugLogger

```go
// BEFORE (v1.7.0)
tkz.SetDebugLogger(myLogger)

// AFTER (v1.8.0)
import "log/slog"
tkz.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
```

## Performance Impact

The token type overhaul delivers ~50% faster parsing with no API changes needed for high-level users:

| Benchmark | v1.7.0 | v1.8.0 | Improvement |
|-----------|--------|--------|-------------|
| SimpleSelect 10 cols | 1542 ns/op | 783 ns/op | **49% faster** |
| SimpleSelect 100 cols | 9736 ns/op | 4843 ns/op | **50% faster** |
| SimpleSelect 1000 cols | 83612 ns/op | 39487 ns/op | **53% faster** |
| SingleJoin | 1425 ns/op | 621 ns/op | **56% faster** |
| SimpleWhere | 736 ns/op | 373 ns/op | **49% faster** |

## License Change

GoSQLX was relicensed from AGPL-3.0 to **Apache License 2.0** in this release cycle (PR #227). This is a more permissive license that allows commercial use without copyleft obligations.

## Quick Checklist

- [ ] Search your code for `token.SELECT`, `token.FROM`, etc. - replace with `models.TokenType*`
- [ ] Search for `tok.ModelType` - rename to `tok.Type`
- [ ] Search for `tok.Type == "..."` (string comparison) - replace with `tok.Type == models.TokenType*`
- [ ] Search for `ConvertTokensForParser` - replace with `ParseFromModelTokens`
- [ ] Search for `SetDebugLogger` - replace with `SetLogger`
- [ ] Search for `pkg/optimizer` imports - replace with `pkg/advisor`
- [ ] Run `go build ./...` to verify
- [ ] Run `go test -race ./...` to validate

## Getting Help

If you encounter issues migrating:
- Open an issue: https://github.com/ajitpratap0/GoSQLX/issues
- Join discussions: https://github.com/ajitpratap0/GoSQLX/discussions
