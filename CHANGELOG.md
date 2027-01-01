# Changelog

All notable changes to GoSQLX will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.21.0] - 2027-01-02 — Correct SQL translation and working settings

`transpile` now translates many statements it used to refuse, and rewrites or
refuses hundreds that it used to copy although the target engine rejects them or
returns a different result. It names every problem in your SQL at once, keeps
your comments, and can use your table definitions (`--schema`). DuckDB is a new
dialect for everything except `transpile`. The bodies of procedures, functions
and triggers are parsed, and dbt models and application parameters can be read.
Column lineage follows whole queries. All 30 lint rules can run from the CLI,
the GitHub Action, MCP and editors, and obey `.gosqlx.yml`. The security scan
reports always-true conditions after `AND`. Error messages, lint reports,
logs and OpenTelemetry spans no longer show passwords written in the SQL
(also fixed in 1.20.1). Settings that were accepted but
ignored, such as `max_file_size`, `max_line_length`, `GOSQLX_CONFIG` and several
VS Code options, now apply. `gosqlx review` checks query changes offline
(experimental). The
[migration guide](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/MIGRATION.md)
lists what to check before you upgrade.

### Breaking Changes
- Translating PostgreSQL, Oracle, Snowflake or ClickHouse to BigQuery now returns an `*UnsupportedConstructError` when two names in a statement differ only in letter case, such as `SELECT -x AS "X" FROM t ORDER BY x`. BigQuery ignores letter case in column names and aliases, so it could read the wrong column or table without an error. Table aliases and CTE names are compared across the statement, column names and aliases within one `SELECT`. Migration: rename one of the two names. A pair that only shows in the schema, not in the statement, is still not found.
- Transpiling to BigQuery now returns an `UnsupportedConstructError` for a
  quoted name that is empty or holds a dot, backtick, backslash or control
  character. This is a deliberate limit of GoSQLX, not a statement of what
  BigQuery can name: BigQuery may read a dot inside backticks as a path
  separator, and the other characters may need BigQuery escape sequences that
  GoSQLX does not write or read yet. Qualified names such as `"ds"."my table"`
  are not affected. To migrate, rename the column or write the BigQuery
  statement by hand.
- Transpiling PostgreSQL `#>`, `#>>` and `#-` to BigQuery now returns an
  `UnsupportedConstructError`. BigQuery reads `#` as the start of a comment, so
  the rest of the statement was lost. To migrate, rewrite the expression by hand
  with BigQuery's JSON functions.
- `gosqlx parse` accepts only one of `--ast`, `--tokens` and `--tree`; two of them together are now an error. Before, one was silently ignored. Migration: run the command once for each view.
- `gosqlx.DefaultFormatOptions().SingleLineLimit` and `ast.ReadableStyle().LineWidth` are `0` instead of `80`, because the limit now has an effect. Migration: set the field to `80` to get lines of at most 80 characters where a break is possible.
- The `FormatterOptions.AlignColumns` field of `cmd/gosqlx/cmd`, which was ignored, is removed. Migration: delete it.
- Move `ast.SelectExtras.RowsExamined` and `ast.SelectExtras.Procedure` to `SelectExtras.MySQL.RowsExamined` and `SelectExtras.MySQL.Procedure`, in Go and in the AST JSON. Both are clauses of MySQL and MariaDB only, and the pointer keeps the size of a SELECT unchanged now that DuckDB has fields of its own. Set them through `SelectStatement.EnsureMySQL()`; read them after checking that `Extras` and `Extras.MySQL` are not nil.
- Statements that end in an incomplete clause are refused. They were accepted and lost the clause: `CREATE VIEW ... WITH` without `CHECK OPTION`, `CREATE` or `REFRESH MATERIALIZED VIEW ... WITH` without `DATA`, `ON DELETE` or `ON UPDATE` without an action, and an empty SQL Server hint list `WITH ()`. To migrate, complete the clause or remove it.
- MySQL and MariaDB no longer read `$$text$$` or `$tag$text$tag$` as a string value; it is now a syntax error (`SELECT $$binary$$ 'x'` used to become `SELECT BINARY 'x'`). Migration: write a string as `'text'`, and a column name that holds `$` between backticks. JavaScript routine bodies (`AS $$ .. $$`) are unchanged.
- Transpiling MySQL or MariaDB `TRIM(... FROM ...)` to SQLite now returns an
  `UnsupportedConstructError` unless the trim string is the default space or one
  plain literal character, and the value is a string literal, `NULL`, or a
  column or parameter written as `CAST(value AS CHAR)`. Earlier releases
  returned output for forms such as `TRIM(BOTH ' ' FROM name)`. To migrate,
  write `TRIM(BOTH ' ' FROM CAST(name AS CHAR))` when the value is text, or
  rewrite the expression by hand.
- Python (`pygosqlx`): a call in a process forked after the library was first used now raises `GoSQLXError` at once. Such a call used to hang or was unsafe, because the Go runtime does not survive `fork()`. Migration: start workers with the `spawn` method (`multiprocessing.get_context("spawn")`, or `ProcessPoolExecutor(mp_context=...)`), or make the first pygosqlx call only after forking.
- SQLite to PostgreSQL translation now refuses a bare `ORDER BY` name that can bind to an unaliased `CASE` or rewritten `IIF` result through its `ELSE` column (#1149). Qualify the sort key or give the result a distinct alias to preserve the original order.
- When translating SQLite to PostgreSQL, `Transpile` returns `*UnsupportedConstructError` for an unqualified `ORDER BY` alias after a wildcard such as `*` or `t.*` (#1149). The wildcard can introduce a competing name and hides the alias position. List the projected columns explicitly, or qualify the sort key if you meant the input column.
- `transpile` now refuses `NUMERIC` / `DECIMAL` / `NUMBER` without a precision from PostgreSQL, SQLite, generic and Oracle `NUMBER` to targets that would drop the decimals (MySQL, MariaDB, SQL Server, Snowflake, ClickHouse, BigQuery, Redshift), in columns and casts; give the precision and scale.
- `transpile` now refuses `LEFT JOIN r ... WHERE r.col IS NULL` to ClickHouse, which fills unmatched rows with type defaults rather than NULL. Migration: write the ClickHouse query with `SETTINGS join_use_nulls = 1`.
- `transpile` to ClickHouse returns an `*UnsupportedConstructError` for Oracle and BigQuery `INSTR` with a start position, and for a correlated subquery that computes with a count or replaces NULL by a value it cannot repeat, such as `(SELECT COUNT(*) + 1 FROM o WHERE o.user_id = u.id)`. To migrate, follow the error's `Hint`.
- `transpile` from MySQL and MariaDB to PostgreSQL writes only `TINYINT(1)` as `BOOLEAN`; a `TINYINT` without a width holds numbers and becomes `SMALLINT`. To migrate, declare flags as `TINYINT(1)` or `BOOLEAN` in the source.
- `transpile` writes other column types than before: PostgreSQL and Oracle `TIMESTAMP` columns become `DATETIME(6)` for MySQL and MariaDB instead of `TIMESTAMP`, and SQL Server `DATETIME2` becomes `DATETIME(6)`. Compare the new output if you match translated SQL by text.
- `transpile` returns an `*UnsupportedConstructError` for a cast to `BOOLEAN` to Oracle, for a MySQL `SERIAL` column to SQL Server, Oracle, Snowflake and Redshift, and for `MODIFY COLUMN` from every source to Oracle. To migrate, follow the error's `Hint`.
- `transpile` now refuses casts to date and time types that SQLite cannot reproduce: `TIME` / `TIMESTAMP` / `DATETIME` casts of values that may have fractional seconds, time-zone-aware types, and literals with fractional seconds, a UTC offset or a non-ISO spelling (typed `TIMESTAMP '...'` literals included). Cast an ISO 8601 literal with whole seconds, cast to `DATE`, or compare the stored text.
- `transpile` now refuses SQL Server `TIMESTAMP` / `ROWVERSION` for every other target; use a binary column that the application or a trigger updates.
- `transpile` to SQL Server now refuses a timestamp precision above 7, Snowflake `TIMESTAMP` without a precision, and casts to `TIMESTAMP WITH TIME ZONE` of values without an offset; give a precision of 7 or less, or a literal that ends in an offset.
- `transpile` now refuses `+` and `-` on a cast to Oracle `DATE` for PostgreSQL, SQL Server, Snowflake and other timestamp targets; use the target's date arithmetic functions.
- `transpile` returns an `*UnsupportedConstructError` for calls it used to copy with another result and cannot write exactly: `CONCAT_WS` of values that may be NULL between ClickHouse or Snowflake and the other engines, `CONCAT` to Oracle and a negative `SUBSTR` start to PostgreSQL when an argument cannot be repeated (such as your own function), a negative `SUBSTR` start to SQL Server, `SUBSTR(s, 0)` from MySQL and MariaDB, `STDDEV(DISTINCT x)` to MySQL and MariaDB, and `TRUNC(x)` from Oracle and Snowflake to SQLite when `x` may be a date. To migrate, follow the error's `Hint`.
- `transpile` writes `CONCAT(a, b)` from MySQL, MariaDB, Snowflake, BigQuery, Redshift and ClickHouse as `a || b` for PostgreSQL and SQLite and as `+` with casts for SQL Server, so that a NULL argument still gives NULL. From PostgreSQL, SQL Server, SQLite and Oracle it wraps the arguments in `COALESCE` for engines where NULL wins. Compare the new output if you match translated SQL by text.
- `transpile` now refuses a `GREATEST` or `LEAST` across those engine groups when an argument that may be NULL cannot be repeated (a subquery, a parameter, or a function other than common ones such as `SUM`, `ROUND` or `LOWER`) or there are more than 8 arguments. Migration: write the `CASE` or `COALESCE` form yourself, or pass non-NULL arguments such as `COALESCE(x, 0)`.
- Translating MySQL, MariaDB or ClickHouse `ISNULL(x)` to SQL Server now returns an `UnsupportedConstructError` instead of emitting an invalid one-argument call (#1149). Use `x IS NULL` as a predicate or `CASE WHEN x IS NULL THEN 1 ELSE 0 END` for a numeric result.
- `transpile` now refuses `->` and `->>` when the target reads the right side differently. MySQL takes a path (`d ->> '$.a'`), PostgreSQL a key (`d ->> 'a'`), so a MySQL query copied to PostgreSQL returned NULL and a PostgreSQL one failed in MySQL. Migration: write the key or the path the target takes.
- `transpile` from MySQL or MariaDB to PostgreSQL, Redshift, BigQuery, Snowflake, Oracle, SQL Server or ClickHouse now returns an
  `*UnsupportedConstructError` for `STD`, `STDDEV` or `VARIANCE` with a quoted
  name or a space before the parenthesis, such as `STDDEV (x)`. MySQL reads such
  a call as the aggregate or as a stored function, depending on `IGNORE_SPACE`.
  Migration: write `STDDEV(x)` for the aggregate, or qualify a stored function
  with its database, `db.stddev(x)`.
- `transpile` now refuses `REGEXP_REPLACE` calls it cannot keep exact: a first-match PostgreSQL call to MariaDB, Redshift or BigQuery; other position, occurrence or flag arguments; and replacement strings whose group references differ (`$1` and `\1`). Migration: write the call in the target's syntax.
- Transpiling to Snowflake now returns `*UnsupportedConstructError` for MySQL and MariaDB secondary indexes (`KEY`, `INDEX`, `FULLTEXT` or `SPATIAL`) in `CREATE TABLE`, `NO MINVALUE` in `CREATE SEQUENCE` or `ALTER SEQUENCE`, and Oracle `ALTER TABLE ... SET UNUSED` (#1044). Review these clauses before migrating the statement. Earlier versions copied them into the output.
- `Transpile` now returns an `*UnsupportedConstructError` for additional statements that the target database rejects (#1149).
  - PostgreSQL rejects MySQL and MariaDB integer display widths, parenthesized comma joins and `CONVERT` with type arguments such as `CHAR(n)`, `TIME(p)` or `DECIMAL(p, s)`. It also rejects Oracle `CYCLE` without `USING`, and SQLite `time()` and `UNSIGNED` column modifiers.
  - SQLite rejects unparenthesized function, cast and binary expression defaults, MySQL and MariaDB `ENUM` declarations, `PERSISTENT` generated columns and qualified wildcards in function arguments.
  - SQLite rejects Oracle character length units such as `VARCHAR2(20 BYTE)`, and PostgreSQL rejects `CHAR(20 BYTE)`, which is padded to a number of bytes.
  - Use `errors.As` to inspect `Construct`, `Pos` and `Hint` before rewriting or skipping the statement. For example, choose an explicit character or byte limit and enforce it with a target-specific check constraint.
- `transpile` to SQL Server returns an `*UnsupportedConstructError` for a built-in function of the source that SQL Server does not have and that has no exact equivalent, such as `LENGTH`, `LPAD`, `MD5`, `TO_CHAR` (Oracle, Snowflake), `JSON_EXTRACT`, `MEDIAN`, `NTH_VALUE`, `TIMESTAMPDIFF` and ClickHouse's `toStartOfMonth`. It used to copy the call, which failed when the statement ran. To migrate, follow the error's `Hint`. A name that is not a built-in function of the source is still copied, because it can be your own function, and so are functions SQL Server has from version 2022 or 2025 (`GREATEST`, `JSON_ARRAYAGG`, `REGEXP_LIKE`).
- Transpiling `SUBSTR(s, n)` between engines that read a start below 1 differently now returns an `UnsupportedConstructError` when `n` may be below 1 and `n` or `s` cannot be written twice, such as `SUBSTR(s, f(n))`, and from MySQL, MariaDB, SQLite, ClickHouse, Oracle, Snowflake or BigQuery to SQL Server. To migrate, use a start that is at least 1, for example `GREATEST(n, 1)`.
- Translating `SYSDATE()` from MySQL or MariaDB to PostgreSQL, SQLite, SQL Server, Oracle, Snowflake or ClickHouse, or from Snowflake to any of these, MySQL or MariaDB, now returns an `*UnsupportedConstructError`. The call used to be copied, but MySQL and MariaDB return the session time and Snowflake returns UTC, so between them the value changed without an error. Migration: use `NOW()` in MySQL and MariaDB if the time the statement started will do, or write the target's function for the current UTC time when coming from Snowflake.
- `transpile` returns an `*UnsupportedConstructError` for more statements that the target engine rejects, where it used to copy them (#1149). To migrate, follow the error's `Hint` or write the statement for the target by hand. Snowflake as the target and translation to the source's own dialect are not affected. The main groups are:
  - Queries: `JOIN ... USING`, `NATURAL JOIN` and row-value `IN` or comparison (SQL Server); `FULL OUTER JOIN` (MySQL, MariaDB); `->` and `->>`; `FILTER (WHERE)` on aggregates other than `COUNT`, `SUM`, `AVG`, `MIN` and `MAX`; `WITHIN GROUP` forms; `TABLESAMPLE`; table functions; `PIVOT` forms; `FOR SHARE`; `CONNECT BY` to MariaDB; frames with `GROUPS` or `EXCLUDE`; functions such as `MEDIAN`, `MODE`, `RATIO_TO_REPORT`, `SUMIF` and `DATABASE`.
  - Writes: `WITH` before `UPDATE` or `DELETE`, table aliases, `SET (a, b) = ...`, `UPDATE ... RETURNING` (MariaDB) and `DEFAULT VALUES`, each where the target lacks the form.
  - Schema and admin: `IF NOT EXISTS` and `IF EXISTS` clauses, `ALTER TABLE` actions, partial and expression indexes, generated and identity columns, `ON UPDATE` actions (Oracle), SQLite's `COLLATE NOCASE` and `RTRIM`, `BEGIN`, `TRUNCATE` options, `SHOW MASTER | SLAVE STATUS` (MariaDB to MySQL) and utility statements.
  - Names: a column or table written bare that is reserved in Oracle, such as `date`, `level` or `session`. Quote it in the source in the case the table has it.
- Cross-dialect transpilation to BigQuery and Redshift now verifies the rendered SQL with the target dialect's parser even when that target has no hazard table. Invalid output, such as PostgreSQL `ILIKE` sent to BigQuery, returns an `UnsupportedConstructError` with `Output` set and the target parser's location. Generic/default targets and same-dialect formatting keep their existing behavior. To migrate, handle the error and rewrite the statement by hand, for example with `LOWER(a) LIKE LOWER(...)` for BigQuery.
- `transpile` returns an `*UnsupportedConstructError` for the remaining statements that a database rejected in the checks of #1149, where it used to copy them. Many of the names below would only have failed when the statement ran. To migrate, follow the error's `Hint` or write the statement for the target by hand. Snowflake as the target and translation to the source's own dialect are not affected. The main groups are:
  - Types the target does not have, such as `TEXT` (Oracle), `ENUM`, `UUID`, `JSONB`, `VARIANT`, `TIMESTAMPTZ` and ClickHouse's own types, and casts to a type MySQL cannot cast to. The names of user types are still copied, except in a MySQL cast.
  - Functions of one engine: SQLite's `datetime`, `strftime`, `julianday`, `unixepoch` and `random`; ClickHouse's `arrayJoin`, `toStartOfInterval` and aggregate states; `CONTAINS`; `AES_ENCRYPT`; `nextval` outside MariaDB; `bool_and` and `bool_or` outside MySQL and MariaDB; `EXTRACT(EPOCH)`; Oracle's `SYSTIMESTAMP`; `JSON_OBJECT(key, value)` and `UUID()` to Oracle.
  - Queries: `WITH` or an `ORDER BY` without a row limit inside a subquery (SQL Server), `->` and `->>` without a `$` path (MySQL), an `INTERVAL` used as a value (MySQL, MariaDB), a row value in the select list, and `sqlite_master` and `mysql.*` tables.
  - Schema and writes: `UNIQUE` (ClickHouse), a second identity column, `SELECT ... INTO` a table, `UPDATE ... FROM` (ClickHouse), `EXPLAIN` and `ALTER TABLE` options, and the schema name `public` (Oracle).
- `transpile`, `gosqlx.Transpile` and `transpiler.Transpile` return an `*UnsupportedConstructError` for statements they used to copy although the target engine rejects them (#1149). Snowflake, BigQuery, Redshift and generic as the target are not affected by this item.
  - Statements: `SET` of a session setting, `SHOW`, `DESCRIBE`, `EXPLAIN` with options, `LOCK`, `GRANT` and `REVOKE` beyond the shared forms, and DDL for objects of one engine (extensions, policies, tablespaces, streams, dictionaries and similar).
  - DDL: `ALTER TABLE` actions, `OR REPLACE` and `IF [NOT] EXISTS` guards, materialized views and `TRUNCATE` where the target does not have them.
  - DML: `MERGE` for MySQL, MariaDB, SQLite and ClickHouse, `MERGE` with `DELETE` or several clauses of one kind for Oracle, `MERGE ... RETURNING` for Oracle and SQL Server, multi-table `DELETE ... USING`, `UPDATE` of a joined table with a qualified `SET` column, `ON CONFLICT ON CONSTRAINT`, `OVERRIDING` and `DEFAULT` as a value for SQLite.
  - Queries: `LATERAL`, `TABLESAMPLE`, `ANY` / `ALL` over an array, `TRY_CAST`, `KEEP`, `IGNORE NULLS`, `SIMILAR TO`, intervals with several units, window `RANGE` offsets the target does not read and names with more parts than the target reads.
  - Migration: code that treated a nil error as "translated" now gets the error earlier, from GoSQLX instead of the database. Read `Construct`, `Hint` and `Pos` with `errors.As`, and rewrite the statement by hand or skip it. There is no option to restore the old output.
- `transpile` now refuses calls it used to copy with another result, or to an engine without the function: `CONVERT_TZ`, `FROM_TZ` and other time zone conversions, `LOCALTIMESTAMP` to SQLite, MySQL `YEARWEEK(d)` to engines other than ClickHouse, `WEEK(d)` without a mode and `EXTRACT(WEEK FROM d)` outside MySQL and MariaDB, `EXTRACT` of `CENTURY`, `DECADE`, `MILLENNIUM`, `JULIAN`, `MILLISECONDS`, `MICROSECONDS` and `TIMEZONE`, and with a schema the difference of two timestamps from PostgreSQL, Redshift or Oracle to an engine that returns a number. Migration: follow the error's `Hint`, for example `WEEK(d, 3)` for ISO weeks.
- `transpile` now refuses an `UPDATE` that names its target again in `FROM` when exactly one of the dialects is SQL Server, and SQL Server `DELETE t FROM ...` for targets other than MySQL and MariaDB: the copied statement updated every row, or did not parse. Migration: name the target once and join the other tables to it in `WHERE`, or filter with `WHERE EXISTS (SELECT ...)`.
- `transpile` now refuses an `UPDATE` between MySQL or MariaDB and another dialect when a `SET` value reads a column assigned earlier in the list (`SET a = b, b = a`): MySQL and MariaDB assign from left to right. Migration: reorder the assignments so that no value reads an earlier column, or compute the values in a joined subquery.
- `ON CONFLICT` to BigQuery and Redshift was copied, which neither reads. It is now a `MERGE` for BigQuery and refused for Redshift.
- Transpiling to BigQuery, Redshift or Snowflake now returns an `UnsupportedConstructError` for a column type or cast without an equivalent there: `ENUM`, `SET`, `ZEROFILL`, arrays, `INET`, `XML`, decimals above 38 digits (Redshift, Snowflake), casts to `UNSIGNED` or `JSON`, and auto-increment columns for BigQuery. Earlier releases copied them. To migrate, follow the error's `Hint`, for example `PARSE_JSON(x)` in place of `CAST(x AS JSON)`.
- PostgreSQL `SERIAL` columns become `GENERATED BY DEFAULT AS IDENTITY (1,1)` in Redshift instead of `IDENTITY(1,1)`, because Redshift rejects explicit values for the latter. `SMALLSERIAL` becomes `INT`, the narrowest type Redshift allows there.
- In SQL Server, `CREATE PROCEDURE`, `CREATE FUNCTION`, `ALTER PROCEDURE`, `ALTER FUNCTION`, `BREAK` and `CONTINUE` no longer produce `*ast.UtilityStatement`. Migration: match `*ast.CreateRoutineStatement`, `*ast.BreakStatement` and `*ast.ContinueStatement`; the source text is in their `Text` field, and `ast.StatementKind` returns the same kind as before. An unkeyed composite literal of `BreakStatement`, `ContinueStatement`, `ReturnStatement`, `CreateRoutineStatement` or `RoutineParam` needs field names. Definitions whose header cannot be typed are still `*ast.UtilityStatement`.

### Added
- The GitHub Action accepts `lint-profile: full` to run all 30 rules when `lint: true`. The default `core` profile keeps the original ten rules and works with older CLIs.
- Read the parameters that applications write in their SQL in every dialect: `?`,
  `:name`, `%s` and `%(name)s`. Turn it on with `--params` on `validate`, `format`,
  `lint`, `parse`, `analyze` and `watch`, or with `validate.params` in `.gosqlx.yml`.
  Formatting keeps every parameter as written, and `IN %s`, `VALUES %s`,
  `INTERVAL %s` and `DATE %s` are accepted.
  - In Go: `gosqlx.WithParameters()`, `gosqlx.LintWithOptions` and
    `FormatOptions.Parameters`, and `SetHostSyntax` on the tokenizer and the linter.
- Python: `pygosqlx.lint(sql, profile="full")` runs all 30 lint rules, including safety, performance and naming checks such as `DELETE` without `WHERE`. The default stays the ten style rules.
- C binding: `gosqlx_lint` accepts `"profile": "core"` or `"full"` in `options_json`.
- `gosqlx format --max-line N`, `format.max_line_length` and `gosqlx.FormatOptions.SingleLineLimit` now work: a line longer than `N` characters is broken after a comma or before `AND` / `OR`. They used to be accepted and ignored. `formatter.Options` and `ast.FormatOptions` have the same setting as `LineWidth`.
- `gosqlx parse --ast` prints the full AST: a `Tree:` block in text, `tree` in YAML and `results.ast.tree` in JSON. It used to print the same summary as without the flag.
- `gosqlx config init --force` replaces an existing file.
- Each GitHub release now includes the `gosqlx` command for Linux, macOS and Windows (x86_64 and arm64) as `gosqlx_<version>_<os>_<arch>`, so installing the CLI no longer needs a Go toolchain. The `gosqlx_tools_*` archives are unchanged.
- Add `schema.TraceColumnLineage` to report the physical columns behind each output of a query, through CTEs (recursive ones too), derived and `LATERAL` tables, `VALUES`, set operations, `USING` and `NATURAL` joins, functions, window functions, `CASE`, scalar subqueries and wildcards. The older trace functions are unchanged.
- Add `schema.Table.OrderedColumns`, which returns the columns in the order of the `CREATE TABLE` statement or of the `AddColumn` calls. `ALTER TABLE ... FIRST`, `AFTER`, `RENAME` and `CHANGE` are followed.
- More syntax from each vendor's guide parses, formats and has its own tree node or field.
  Translating a form that the target lacks is refused by name.
  - Snowflake: `CONNECT BY`, `->>` flows, `MERGE ... ALL BY NAME`, `SELECT {*}`, typed lambda
    parameters, `db..t`, `CREATE OR ALTER TABLE`, `USING TEMPLATE`, masking and row access
    policies and tags on tables and views, `SEMANTIC_VIEW(...)`, `WITH p AS PROCEDURE`,
    `DESC RESULT`, `COMMENT IF EXISTS`, and clustering actions of `ALTER TABLE`.
  - Redshift: `MINUS`, `#temp` tables, SUPER navigation, `UNPIVOT ... AT`, `MERGE ... REMOVE
    DUPLICATES`, `APPROXIMATE PERCENTILE_DISC`, row-level security and masking policies,
    datashares, `CREATE GROUP`, `CANCEL`, `USE`, `ALTER COLUMN ... ENCODE` and external partitions.
  - BigQuery: `WITH(...)` expressions, `SELECT WITH DIFFERENTIAL_PRIVACY` and
    `AGGREGATION_THRESHOLD`, `RANGE<T>` literals, `EXTRACT(WEEK(day) ...)`, `LEFT JOIN UNNEST`
    without `ON`, table functions, search and vector indexes, `CREATE TABLE ... COPY | CLONE`,
    `NOT ENFORCED` keys, materialized view `PARTITION BY` / `CLUSTER BY`, `ALTER | EXPORT MODEL`
    and `UNDROP SCHEMA`.
  - ClickHouse: `PASTE JOIN`, `DESCRIBE (SELECT ...)` and of a table function, `view(SELECT ...)`,
    `INSERT INTO t (* EXCEPT(a))`, `INSERT ... FROM INFILE`, `CLONE AS`, `REFRESH EVERY`,
    `1_000`, `nan`, `inf`, `j.a.:Int64` and `j.^a`.
  - PostgreSQL: `NULLS [NOT] DISTINCT`, `EXCLUDE`, `WITHOUT OVERLAPS`, `NOT VALID`, `COMPRESSION`,
    virtual generated columns, typed tables, view options, SQL/JSON constructors, `IS JSON`,
    `IS NORMALIZED`, `RETURNING WITH`, `JOIN USING (...) AS j`, `AT LOCAL`, `VARIADIC`,
    array and composite assignment targets, and `ALTER` of publications, subscriptions, foreign
    data wrappers, foreign tables, collations, conversions, text search objects, operators,
    aggregates, event triggers, large objects, statistics, languages, rules, routines and groups.
  - MySQL and MariaDB: `SIGNAL`, `GET DIAGNOSTICS`, `CREATE TABLE ... IGNORE | REPLACE ... SELECT`,
    `{ OJ ... }` joins, multi-valued indexes, engines per partition; `IMPORT TABLE`,
    `ALTER INSTANCE` and `CLONE LOCAL` for MySQL; `LIMIT` in aggregates, vector indexes and
    `COMPRESSED` columns for MariaDB.
  - SQLite: postfix `NOT NULL`, several `ON CONFLICT` clauses, `DELETE ... INDEXED BY`.
  - SQL Server: `MERGE TOP`, table hints on `INSERT`, `WITH XMLNAMESPACES`, `OPENXML`,
    `CHANGETABLE`, `NEXT VALUE FOR ... OVER`, JSON null clauses, `UPDATE ... .WRITE`,
    `TRUNCATE ... WITH (PARTITIONS ...)`, `TEXTIMAGE_ON`, full-text and vector indexes,
    `VECTOR_SEARCH`, symmetric keys, `SEND` and `RECEIVE`.
  - Oracle: `CAST ... DEFAULT ... ON CONVERSION ERROR`, `CURSOR(...)`, `1.5f` and `1.5d`,
    multiset operators and conditions, `JSON {...}`, `JSON_OBJECT` clauses, `XMLQUERY`,
    `FETCH APPROX`, object and clustered tables, domain and vector indexes, JSON duality views
    and `INTERVAL ... YEAR(p)`.
- Oracle and MariaDB `CONNECT BY` queries now translate to Snowflake and Redshift. `NOCYCLE`,
  `CONNECT_BY_ISLEAF` and `CONNECT_BY_ISCYCLE` are refused by name.
- BigQuery pipe syntax: `FROM t |> WHERE a > 1 |> AGGREGATE COUNT(*) AS n GROUP BY b`
  parses and formats wherever a query may stand (statement, subquery, CTE, `INSERT`,
  `CREATE TABLE ... AS`, `CREATE VIEW`, `MERGE`). The tree is the new `ast.PipeQuery`
  with one `ast.PipeOperator` per `|>`. Table and column extraction, the security scan,
  the linter and the optimizer advice read it. Translating it to another dialect is
  refused.
- BigQuery field access without parentheses on any value: `STRUCT(1 AS a).a`,
  `f(x).b`, `f(x)[OFFSET(0)].b`, `CAST(x AS STRUCT<a INT64>).a` and `f(x).*`.
- Redshift materialized views take `AUTO REFRESH YES | NO`, `BACKUP`, `DISTSTYLE`,
  `DISTKEY` and `SORTKEY`, and `ALTER MATERIALIZED VIEW` parses for Redshift and Snowflake.
- Set operations that match columns by name: `UNION ALL BY NAME` for BigQuery and
  Snowflake, and BigQuery's `ON (...)`, `CORRESPONDING` and `INNER | LEFT | FULL [OUTER]`
  forms, in `ast.SetOperation.ColumnMatch`. Translating them is refused.
- `MATCH_RECOGNIZE` for BigQuery, in `FROM` and as a pipe operator.
- ClickHouse `FROM t SELECT a`, and a comma after the last select item for BigQuery,
  Snowflake and ClickHouse.
- `task docs:examples` and a CI step compile the complete Go programs in `README.md` and `docs/`, and check that shorter snippets and the `docs/api/` pages only name functions, types and fields that exist.
- Add DuckDB as a dialect with its own grammar (`duckdb`, `keywords.DialectDuckDB`). Parsing, validation, formatting, linting, highlighting and the editor support take it through `--dialect duckdb`, `.gosqlx.yml`, the GitHub Action, the MCP server, the Python package and the VS Code extension.
  - Queries: `FROM t SELECT a`, `SELECT * EXCLUDE / REPLACE / RENAME`, `COLUMNS(...)`, `GROUP BY ALL`, `QUALIFY`, `UNION BY NAME`, `ASOF` and `POSITIONAL` joins, `PIVOT` and `UNPIVOT`, `USING SAMPLE`, files as tables, and `USING KEY` in recursive queries.
  - Expressions: lists, structs, maps, lambdas in both spellings, list comprehensions, slices with a step, method calls and `name: expr` aliases.
  - Statements: `MERGE` with `USING (key)` and column-free actions, `INSERT BY NAME`, `EXPLAIN` of any statement, `COPY`, `ATTACH`, `SUMMARIZE` and the other DuckDB commands.
  - Of the 2,898 statements in DuckDB's documentation that the engine accepts, 2,894 parse and format.
  - `validate` checks the form of the commands it keeps as written and says when one was not checked, as for the other dialects.
  - Translation does not support DuckDB yet: `transpile` refuses it as a source or a target.
- Set `gosqlx.lintProfile` in VS Code or `initializationOptions.lintProfile` in other LSP clients to enable `core` or `full` lint diagnostics. The default `off` keeps syntax checks only. Changing the profile rechecks open documents.
- The language server and the VS Code extension support go to definition, find references and rename for tables, views, table aliases and common table expressions in the open file. Names follow the scopes, letter case and quoting of the configured dialect. A rename is checked first and refused with a reason when the new name is reserved, already used, or would change what a reference means. Columns, column aliases and other files are not covered.
- Translated SQL now runs on PostgreSQL, MySQL, MariaDB, SQLite and ClickHouse every night and on each pull request that changes the transpiler. The run fails when a translation returns other rows, or is rejected or refused where it worked before. `task engines` runs the same check locally with Docker.
- Read SQL files that hold Jinja, such as dbt models. Turn it on with `--jinja` on
  `validate`, `format`, `lint` and `watch`, or with `validate.jinja` in
  `.gosqlx.yml`. Every `{{ }}`, `{% %}` and `{# #}` is written back as it was, and
  formatting refuses a file when it cannot do that. The template is not run.
  - In Go: `gosqlx.WithJinja()` and `FormatOptions.Jinja`.
  - `lint --auto-fix` leaves out a correction that would move SQL across a
    construct and makes the others. In Go: `linter.Linter.FixAccepted`.
- Add `gosqlx lint --profile full` to run all 30 built-in rules, including safety, performance and naming checks. The default `core` profile keeps the ten style rules. Go callers can build the same full rule set with `rules.FullRules(cfg)`.
- `gosqlx lint --auto-fix` fixes findings of four more rules. It aligns columns (L006), moves commas to the configured side of the line break (L008), inserts `AS` before aliases when L009 has the new `as: explicit` parameter, and with `--profile full` rewrites `OR` chains as `IN` (L021). Comments, strings and line endings stay as they are. A finding without one safe correction is only reported: for example, L021 leaves decimals, `NULL`, parameters and ClickHouse queries alone.
- `gosqlx lint`, `gosqlx action` and the language server now obey the `rules`, `ignore` and `default_severity` settings of `.gosqlx.yml`. `enabled: true` adds a rule to the profile, and L003, L004, L005, L007 and L008 take `params`, for example `max_length` for L005. Editors check open documents again when the file changes.
- A `-- gosqlx:ignore L016` comment silences a finding on its line, or on the next line of SQL when it stands alone. `-- gosqlx:ignore-file L016` covers the file. Every linter obeys the comments, and `--auto-fix` leaves silenced findings alone.
- `linter.Linter.Fix(sql)` applies every automatic fix. `config.Find`, `Config.BuiltinRules`, `Config.Select` and `Config.Validate` give Go programs the settings the command uses.
- Add an optional `profile` to MCP `lint_sql`. Choose `full` for all 30 rules or keep the default `core` for the ten style rules. `analyze_sql` continues to use `core`.
- Add `schema.TraceNestedSelectDependencies` to trace physical columns through aliased derived tables with separate outputs, JOIN ON and WHERE dependencies for each SELECT.
- Add the npm package `gosqlx` for Node.js 20+ and browsers, with TypeScript types. `await load()` gives `parse`, `validate`, `format`, `lint`, `analyze`, `highlight`, `transpile`, `optimize`, `checkSchema` and `lineage`, all running in WebAssembly. It is built and tested in this repository and is not published to npm yet.
- Python: `optimize()` returns optimizer advice, `check_schema()` checks tables and columns against `CREATE TABLE` statements, and `lineage()` finds the table columns behind each result column of a query, through `WITH` queries, subqueries, `UNION` and wildcards. The C library has the same functions as `gosqlx_optimize`, `gosqlx_check_schema` and `gosqlx_lineage`.
- Add `schema.LoadCatalogFromAST` to build a catalog from statements parsed in any dialect.
- Add experimental offline query review in `pkg/review` and `gosqlx review`. Compare rollout snapshots, check Go scan destinations, reproduce result changes with synthetic SQLite tests, flag repeated SUM contributions, preview bound column renames and rank queries with local fingerprint counts. An optional composite Action summarizes rollout checks.
- Parse the Redshift forms `QUALIFY`, `GROUP BY ALL`, `START WITH` / `CONNECT BY`,
  `SELECT * EXCLUDE ...` and `APPROXIMATE COUNT(DISTINCT x)`, so transpiling to
  Redshift no longer refuses them.
  - As Redshift requires, `QUALIFY` directly after a table name needs a table alias.
- The bodies of PL/pgSQL, MySQL, MariaDB and PL/SQL routines are parsed: procedures, functions, Oracle package bodies and triggers (compound triggers included), MySQL and MariaDB triggers and events, anonymous PL/SQL blocks, MariaDB blocks, PostgreSQL `DO` blocks and `LANGUAGE sql` functions. The statement stays a `*ast.UtilityStatement` (or `*ast.CreateTriggerStatement`), and its new `Body` field, an `*ast.RoutineBody`, holds the declarations and statements. Blocks, `IF`, `CASE`, loops, assignments, cursors, exception handlers and dynamic SQL are `*ast.ProcedureStatement` nodes; the SQL between them has its usual types. A statement GoSQLX cannot parse stays a verbatim `*ast.UtilityStatement` inside the body.
- New types: `ast.RoutineBody`, `ast.ProcedureStatement`, `ast.ProcedurePart`. New fields: `UtilityStatement.Body`, and `SelectInto.BulkCollect` for Oracle `SELECT ... BULK COLLECT INTO`.
- Add `schema.NewScopedCatalogValidator` and `schema.ValidateQueryScoped` for opt-in checks of schema-qualified tables and correlated SELECT subqueries. It reports conflicting table aliases: tables in different schemas can share a name, but an ambiguous short qualifier requires a schema name or a distinct alias.
- Check nonrecursive CTE bodies and their projected columns in the opt-in scoped catalog validator. Resolve earlier CTEs and correlated references, and warn when output names cannot be determined safely.
- Check `JOIN ... USING` columns in the opt-in scoped catalog validator. Bare keys resolve to the merged output while qualified names retain their original bindings.
- Add `schema.TraceSelectLineage` to report the physical columns behind each output of a simple SELECT, with diagnostics for ambiguous references and unsupported expressions.
- Add `schema.TraceSelectDependencies` to trace physical columns in each JOIN ON and WHERE separately from SELECT outputs. Existing `TraceSelectLineage` reports are unchanged.
- Parse `[NOT] DEFERRABLE` and `INITIALLY DEFERRED | IMMEDIATE` constraint
  clauses for Snowflake, which documents them.
- SQL Server compound assignment in `UPDATE` and `MERGE` SET lists (`+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `^=`, `|=`) now parses and formats. The value of such an item is the expression `a + b`, marked in `BinaryExtras.CompoundAssignment`; `ast.SplitAssignment` returns the operator and right side as written. Transpiling to another dialect writes `a += 1` as `a = a + (1)` and then translates or refuses that expression as usual.
- `transpile` translates many constructs it used to refuse; of the queries and writes in the benchmark corpus, 29.8% are refused now, down from 35.5%. What has no exact equivalent stays refused. The full list is in the CLI guide under "Common forms".
  - Dates: shifts, differences, truncation, fields and formats between all engines, SQLite `date()` modifiers and ClickHouse `toStartOf...()` included.
  - Queries: `QUALIFY`, `DISTINCT ON`, `LIMIT BY`, `WITH TIES`, `PERCENT`, `ROWNUM`, Oracle `(+)`, `CROSS APPLY` and `LATERAL`, row generators, sequences, plan hints, and ClickHouse `PREWHERE`, `FORMAT`, `SETTINGS`, scalar `WITH` and semi joins.
  - Writes: `UPDATE` and `DELETE` with joins or a row limit, `RETURNING` and `OUTPUT`, `SELECT ... INTO`.
  - Text aggregates with their order, separator and window, `CONVERT` styles, `DECODE`, `NVL2`, `<=>`, `XOR` and `= ANY(ARRAY[...])`.
- Every refusal of `transpile` names the construct in your SQL, its position and what to write instead. Before, 2,929 of the refusals in the benchmark corpus showed only an error of the target's parser about SQL you had not written.
- `Transpile` and `gosqlx transpile` report every construct the target cannot express, not only the first. Several constructs are returned as the new `*transpiler.UnsupportedConstructsError`, with the statement number and position of each. `errors.As` with a `*transpiler.UnsupportedConstructError` still finds the first one, and a single construct keeps its error and text.
- `gosqlx transpile --schema FILE` and `gosqlx.TranspileWithOptions` read the `CREATE TABLE` statements of the source, so column types decide how a division is translated.
  - `a / b` on integer columns, `SUM(qty) / COUNT(*)` and decimal divisions return the same values on PostgreSQL, MySQL, MariaDB, SQLite and ClickHouse, or are refused.
  - `d + 7` and `d1 - d2` on `DATE` columns are translated, and upserts use the unique keys of the table.
- Translate upserts. `INSERT ... ON CONFLICT (key) DO UPDATE` and `DO NOTHING` are written as `ON DUPLICATE KEY UPDATE` for MySQL and MariaDB, and as `MERGE` for SQL Server, Oracle, Snowflake and BigQuery. MySQL `ON DUPLICATE KEY UPDATE` is written as `ON CONFLICT DO UPDATE` for SQLite, and for the other engines when a `CREATE TABLE` in the same script shows which unique key it means. An upsert that would store other rows in the target is still refused, for example one whose rows may repeat a key. The CLI guide has the rules.
- Give a derived table without an alias one (`derived_1`) for MySQL, MariaDB and SQL Server, which require it. `INSERT INTO t SET a = 1` is written with a column list for every other engine.
- SQL Server `CREATE [OR ALTER]` and `ALTER` of `PROCEDURE`, `PROC` and `FUNCTION` now parse to `*ast.CreateRoutineStatement`, with the name, the parameters and the statements of the body typed. Inline table-valued functions (`RETURN SELECT ...`, `RETURN (WITH ... SELECT ...)`), functions without `AS` and `AS EXTERNAL NAME` are included. A body statement GoSQLX cannot parse stays a verbatim `*ast.UtilityStatement` inside the body.
- `BREAK` and `CONTINUE` parse to `*ast.BreakStatement` and `*ast.ContinueStatement` in SQL Server.
- New fields: `ReturnStatement.Query`; `BreakStatement.Text`, `ContinueStatement.Text`; `CreateRoutineStatement.Text`, `ParamsParens`, `OmitAs` and `BodyUnterminated`; `RoutineParam.NotNull` and `Out`.
- `gosqlx validate` says when a statement was accepted without being checked. `LOAD DATA`, `UNLOAD`, `BULK INSERT`, `EXPORT DATA`, `SET`, `SHOW`, `USE`, `CREATE ROLE`, `COMMENT ON`, `ALTER TABLE` actions and the other statements kept as written are compared with the statement forms of their dialect. `LOAD DATA nonsense`, which was plain "Valid SQL", now adds "1 statement(s) were not fully checked: line 1".
  - Nothing that parsed before is rejected. The exit code stays 0 without `--strict`.
  - `AST.UncheckedStatements()`, JSON output, MCP `validate_sql` and the WASM build report the same statements. SARIF uses the new rule `sql-unchecked-statement`.
  - New fields: `ast.UncheckedStatement.Procedural`, and `Unchecked` on `ast.UtilityStatement`, `ast.SetStatement`, `ast.UseStatement` and `ast.AlterTableOperation`.
  - `parser.WithoutStatementChecks()` skips the comparison where the report is not needed. The linter uses it, so the `Unchecked` fields are false in `linter.Context.AST`.
- Parse and render BigQuery `GROUP BY ()` as a standalone grouping clause and Redshift `COUNT(ALL expression)` with one argument. Redshift preserves the explicit `ALL` in aggregate and window calls.
- Save the playground's parsed query as an animated GIF. It is made in the browser, so the SQL is not uploaded.
- Add a 26-second intro video to the gosqlx.dev homepage and the README. Its source is in `tools/intro-video`.

### Changed
- Rework the gosqlx.dev Benchmarks page: scrolling runs the bars on one shared clock and takes the parser comparison through all 11 queries, each query shows its SQL, and the full tables are one click away.
- Rework the gosqlx.dev blog: a panel beside the post list shows code from the post you scroll to, point at or focus, and posts have a reading progress line, a table of contents, wider code blocks and related reading.
- Rework the gosqlx.dev changelog: choose the version you use to see what changed since, filter releases by kind of change, and see how many changes of each kind a release lists. A mark follows the release being read. Release pages have a table of contents and a reading progress line. The changelog page is 84 KB of HTML instead of 594 KB, and scrolling it no longer downloads the release pages. It also shows its content with JavaScript off, where it used to be blank.
- **Website compare pages**: the table stays in place while the page scrolls through the libraries, lining each up next to GoSQLX. You can also choose one by click, keyboard or swipe on phones, and hide the rows that match. The detail pages show measured parse times as bars.
- Rework the docs pages on gosqlx.dev: the docs home lists every page with a description and all 15 packages, the menu keeps its place between pages, and the page contents stay one tap away on phones.
- Rework the gosqlx.dev homepage around two demos built from real GoSQLX output: one query turning from text into tokens into a syntax tree, and one MySQL query rewritten for each of the 8 dialects. Every section is driven by the page scroll, forwards and backwards, and the demos and API examples stay in place while the scroll goes through each of their tabs. When the page comes to rest the demos go on through their steps by themselves, and a click, tap or key takes over at any point. Motion eases in and out of every stop, and a new choice bends a running move instead of restarting it.
- Rebuild the gosqlx.dev playground around one query with every answer at once, instead of tabs: a headline that says what the query touches and what is wrong with it, the query in all eight dialects with the changed words marked, one list of security, lint and speed findings, the syntax tree, and a Go program for each task, which the page scroll steps through. Until a visitor uses the tool, the page scroll also steps through the example queries. Converted versions flag functions GoSQLX left as written, common typing mistakes get a checked one-click fix, and Copy link keeps the query in the part of the link that is not sent to a server.
- The VS Code page on gosqlx.dev now has an interactive editor that walks through five steps as you scroll, or by itself when you stop, and can be paused or tried by hand. Its errors, keyword help, suggestions, lint warnings and formatting are recorded from the extension's language server at build time.

### Performance
- Parsing does 2 to 3% less work on SQL Server and Oracle scripts, and less in every dialect: names are screened by
  length and first and last letter before they are compared with the keywords, and the check for `U&"..."` names no
  longer loads the word record of every token.
- Lint rules L022 and L029 no longer walk the syntax tree when nothing in it can match: running all rules takes about 17% less time on the benchmark corpus. Findings are unchanged.
- `ScanSQL` no longer takes quadratic time on a long run of open parentheses after `WHERE` (200,000 of them took 30 seconds, now about 0.1).
- `ScanSQL` finds the words that decide whether a text needs the full analysis in one pass instead of three: about 5 to 12% faster on the real-world statements.
- `security.Scanner.ScanSQL` allocates less on long scripts: its lexer tokens are
  half as large (12 bytes, from 24). A 1 MB script scanned with an empty buffer
  pool allocates about 25% fewer bytes.
- Parsing single-digit numeric literals avoids a temporary allocation while preserving the original spelling and independent AST nodes (#1151).
- `transpiler.Transpile` no longer reads the whole script again for every
  statement in it, so its prefilters cost time linear in the script length.
- SQL Server linting reuses the AST walker's buffer for blocks, `TRY...CATCH`, `IF` branches and `WHILE` loops, avoiding temporary child slices (#1151).
- Rendering SQL Server `DECLARE` variables, `EXEC` arguments and `PRINT` string literals reuses the statement buffer, saving intermediate strings without changing the SQL (#1151).
- Parsing allocates less: SQL Server scripts build qualified names such as `dbo.orders` in shared chunks, and `CREATE TABLE` sizes its column list once. Lint rules L022 and L029 reuse their walk state. The SQL Server benchmark corpus lints with about 11% fewer allocations.
- Walking SQL Server `EXEC`, `DECLARE`, `SET @v`, `PRINT`, `THROW`, `RAISERROR` and `WAITFOR` statements appends their children to the walker's buffer instead of allocating child slices (#1162, #1168).
- Parsing a SQL Server `DECLARE` of a single variable keeps the variable in the statement's allocation (#1171).
- `gosqlx validate` no longer slows down quadratically on scripts that it checks statement by statement, such as files with more than 1,000,000 tokens.

### Behavior changes
- `gosqlx format` breaks long lines when the configuration file sets `format.max_line_length`, so `format --check` can ask to reformat files that passed before. Files written by `gosqlx config init` before this release hold `max_line_length: 80`.
  - The default is now `0` (no limit), so output without the setting is unchanged. `config init` writes `0`.
  - Migration: set `max_line_length: 0` to keep the old output, or run `gosqlx format -i` once. A Go caller that sets `SingleLineLimit` gets wrapped lines too: set it to `0` to keep the old output.
- `gosqlx analyze` with a focus flag, or with an `analyze.*` key set to `false`, shows only the chosen parts. The overall score, grade and issue counts cover those parts, and JSON and YAML leave out `security_score`, `performance_score` or `complexity_metrics` of the others.
  - Migration: scripts that read those fields should drop the focus flag or pass `--all`.
- `START WITH` / `CONNECT BY` is now read and written between `WHERE` and
  `GROUP BY`, the order Oracle requires. Before, the correct order with
  `GROUP BY` failed to parse. The old order is still read for Oracle and MariaDB.
- Redshift reads `MINUS` as a set operator. It is a reserved word there, so it is no longer
  taken as an alias (`SELECT a FROM t MINUS SELECT a FROM u` was two statements), and
  `#name` is one table name instead of an operator and a name.
- With the SQL Server dialect, fingerprint normalization of `- @@ name` (a unary sign, `@@`, a space and a word) now writes `-@@name`, so normalizing the result again no longer changes it. The fingerprint of such statements differs from v1.20.0: recompute stored keys for them. `-@@name` and other forms keep theirs.
- `gosqlx format -i` with inline SQL is now an error. It used to ignore `-i` and print the result.
- `GOSQLX_CONFIG` is now read. A file it names that is missing or invalid is an error.
  - Workflows that set the Action's `config` input can get new results, because the file's dialect, strict mode and format style now apply. Remove the input to keep the old result.
- `gosqlx lint --auto-fix` and the `Fix` methods of L006, L008 and L021 change SQL that earlier versions only reported. Set `enabled: false` for a rule in `.gosqlx.yml` to keep it out of the fixes.
- L008 no longer reports commas in SQL that does not tokenize, such as an unterminated string.
- L008 finds a misplaced comma that has a comment next to it, such as `a, -- note` with the leading style. Before, it looked only at the first and last character of a line.
- A `.gosqlx.yml` with `rules`, `ignore` or `default_severity` now changes what `gosqlx lint`, `gosqlx action` and the editors report. Before, the command warned about these keys and ignored them.
- `params` under a rule now take effect in `pkg/linter/config`, and a value the rule cannot use is an error from `config.Load`.
- `config.Load` in `pkg/linter/config` reports an unknown key in `Config.Warnings` instead of failing, and accepts the `format`, `validate`, `output` and `analyze` sections of the command.
- The `RULES` setting of `gosqlx action` accepts all 30 rules. Before, it ignored L011-L030.
- A negative `validate.security.max_file_size` is a configuration error. `0` means the 10 MB
  default.
- `highlight`, `transpile`, `optimize`, `watch` and `action` load `.gosqlx.yml` for the file size
  limit when they read files, so an invalid configuration file is now an error for them too.
- `lint -r` and `action` reject files over the limit (10 MB by default) before reading them.
- `lint --security` fails when it cannot read a file again for the scan. Before, it skipped the file.
- `gosqlx-mcp` now has `--help` and `--version`, and exits with an error on any
  other argument except `--stdio`. It used to ignore unknown arguments and start
  the HTTP server, so a mistyped `--stdio` looked like a hang.
- Tools now see into PL/pgSQL, MySQL, MariaDB and PL/SQL bodies.
  - `gosqlx analyze` and the `Extract*` functions list the tables, columns and functions a body uses. Parameters, declared variables and loop indexes are not listed as columns. Lint rules that walk the tree, such as L016 (`SELECT *`), report on the body.
  - `validate` reports each body statement it could not parse, at its own line and column, instead of the whole routine. A routine whose body is fully parsed is no longer counted, so `validate --strict` accepts it.
  - `format`, `transpile`, `SplitStatements` and fingerprints work from the source text of these statements as before.
- An unkeyed composite literal of `ast.UtilityStatement` or `ast.SelectInto` needs field names, because both have a new field.
- Parsing a script with such bodies takes longer, because their statements were skipped before: the Oracle benchmark script, which has several, parses 7 to 9% slower with 12% more allocations and 15% more memory. Scripts without procedural code are not affected.
- `schema.LoadCatalogFromDDL` leaves `Catalog.DefaultSchema` empty when the DDL has several schemas and neither `USE` nor a table without a schema. It used to pick one of them at random, so an unqualified table name could resolve to a different table on each run. Set `DefaultSchema` to choose one.
- Security scan (`Scanner.ScanSQL`, `Scanner.Scan`, `gosqlx lint --security`, `gosqlx analyze`, MCP `security_scan`): an always-true term added with `AND` after another term (`WHERE id = 1 AND 1 = 1`, `AND 'a'='a'`, `AND TRUE`), or placed between an `OR` and an `AND` (`WHERE name = '' OR 'a'='a' AND pw = ''`), is now a MEDIUM `TAUTOLOGY` finding. It was not reported before.
  - A constant that leads its condition or parentheses is still the query-builder idiom and is not reported: `WHERE 1=1 AND status = $1`, `(1=1 AND x = 2)`, `JOIN ... ON 1=1`.
  - Migration: an ORM that writes `AND 1=1` after other terms, as Prisma does for an empty filter, now gets a MEDIUM finding, so `IsClean()` is false and `gosqlx lint --security` fails on that SQL. To act only on stronger findings, use `HasHighOrAbove()` or `NewScannerWithSeverity(security.SeverityHigh)`.
- `transpile` writes the source's default precision on a bare `DECIMAL` / `NUMERIC` where the target's default differs (MySQL `DECIMAL` to PostgreSQL is `DECIMAL(10,0)`), and writes `NUMBER` for an unconstrained `NUMERIC` going to Oracle.
- `Transpile` and `gosqlx transpile` keep the comments of the source, which they used to drop without a word. The SQL itself is unchanged.
  - Comments are written in the target's form: MySQL `# note` becomes `-- note`, and nested block comments are unnested for targets that do not nest them.
  - For another dialect, optimizer hints (`/*+ */`) and MySQL and MariaDB executable comments (`/*! */`) become plain comments that do nothing. With the same source and target dialect they are kept as written, and one that cannot be put back at its place is an error (`formatter.ErrUnplaceableComment`), as in `gosqlx format`.
  - Migration: code that compares transpiled text, or puts it on one line, should expect comments. Remove them from the source first if they are not wanted.
- `transpile` returns SQL for many statements that were an `*UnsupportedConstructError`, and other SQL for some that were copied. Compare the new output if you match translated SQL by text or rely on the error.
- `transpile` keeps the NULL handling of `GREATEST` and `LEAST` between engines that skip NULL arguments (PostgreSQL, Redshift, SQL Server, ClickHouse) and engines that return NULL (MySQL, MariaDB, Oracle, Snowflake, BigQuery), with a `CASE` or `COALESCE` form when an argument may be NULL.
- `transpile` from MySQL and MariaDB to PostgreSQL writes `BIGSERIAL` instead of `SERIAL` for `BIGINT UNSIGNED` and `INT UNSIGNED AUTO_INCREMENT` columns, and `BIGSERIAL UNIQUE` for a `SERIAL` column. Widen the keys of tables created from the earlier output, and the columns that refer to them.
- `transpile` refuses `MEDIAN` for SQLite and BigQuery and `MEDIAN ... OVER` for PostgreSQL, a MySQL `SERIAL` column that is not the primary key for SQLite, and date functions of MySQL on a text with a time-zone offset. They were copied or gave another result.
- A statement whose translation the target's parser rejects now fails with `transpile: rewrite:` and a position in the source, no longer with `transpile: verify:` and `Output` set. `Cause` is set only when the construct could not be named.
- `transpile` keeps the number of matches `REGEXP_REPLACE` replaces: it adds the `g` flag for a PostgreSQL target, writes occurrence `1, 1` (MySQL, Oracle, Snowflake, SQL Server) or `replaceRegexpOne` (ClickHouse) for a PostgreSQL call without `g`, and turns the flags `g`, `i`, `c` into the target's arguments. A call from an engine that matches case passes `'c'` to MySQL, whose default collations ignore case.
- Tools now see into SQL Server procedure and function bodies.
  - `gosqlx analyze` and the `Extract*` functions list the tables, columns and functions the body uses, and lint rules that walk the tree, such as L016 (`SELECT *`), report on it.
  - `format` lays the definition out: the header, `AS`, then one statement per line, indented inside blocks. It used to keep the source text. A comment keeps its place.
  - `validate` no longer counts a definition whose body is fully parsed as not fully checked, so `validate --strict` accepts it.
  - Formatting can drop an `AS` before a table alias in the body, as it does in a trigger. The fingerprint of a `CREATE` statement keeps that `AS`, so it differs before and after formatting. Fingerprints of unchanged SQL text are the same as before in every mode.
- In SQL Server, a procedure or trigger body written without an enclosing `BEGIN ... END` now runs to the end of the batch (`GO` or the end of the input), as on the server. `CREATE PROC p AS SELECT 1; SELECT 2` is one statement; the parser and `SplitStatements` used to return two. A body that is one `BEGIN ... END` block still ends with that block. Put `GO` before a statement that follows such a definition.
- `gosqlx validate --strict` and `validate.strict_mode` also fail on a statement kept as written in a form GoSQLX does not know, not only on procedural code. They also report the code of a PostgreSQL `DO $$ ... $$` block, which was missed.
- `SHOW` in a form the dialect does not have parses to `*ast.UtilityStatement` instead of `*ast.ShowStatement`.
- `Normalize`, `NormalizeWithOptions` and `Fingerprint` redact an Oracle password written as a name:
  `IDENTIFIED BY pw REPLACE old` becomes `IDENTIFIED BY ? REPLACE ?`. Stored fingerprints of such statements
  change; other statements keep theirs. The legacy mode is unchanged.
- They also redact the hash in MySQL's `IDENTIFIED WITH plugin AS 'hash'`, which was taken for an alias, and the
  value of SQLCipher's `PRAGMA key` and `PRAGMA rekey` in double quotes or as a name.
- They mask the login and signature of a URL used as a table name (`FROM "https://host/file?sig=..."`).
- They redact the string of Redshift's `CREDENTIALS AS '...'`, and Oracle's further passwords: the list in
  `GRANT CONNECT TO a, b IDENTIFIED BY x, y`, the new one in `ALTER KEYSTORE PASSWORD IDENTIFIED BY x SET y` and
  `CONNECT u/x`.
- `linter.FileResult` has a new unexported field. Code that builds one must name the fields.

### Fixed
- The GitHub Action posts per-file PR validation results and generates SARIF even when invalid SQL fails validation. SARIF preserves filenames containing whitespace, and a failed report generation cannot upload an older report.
- GitHub Action: a relative `working-directory` no longer fails with "Working directory does not exist".
- GitHub Action: `files` accepts paths and patterns separated by spaces or newlines, `{a,b}` alternatives and `dir/**/sub/*.sql`. These matched no file before, so the step passed without checking anything. An entry that matches no file is now a warning annotation.
- `gosqlx analyze` no longer prints an empty title for security and performance issues in its text report.
- Transpiling to BigQuery writes quoted names in backticks. They were written
  in double quotes, which BigQuery reads as string literals, so a filter such as
  `WHERE "id" = 1` compared text instead of the column.
- The module builds for 32-bit platforms again (`GOARCH=386`, `arm`). CI now checks it.
- `gosqlx validate <directory>` validates the directory's `.sql` files, as `lint` and `format` do, including with `--stats` and `--output-format sarif`.
- `gosqlx format --check` accepts newline-terminated stdin and checks inline SQL instead of printing it.
- `gosqlx watch` uses the format style and `validate.dialect` from the configuration file.
- `gosqlx analyze --security`, `--performance`, `--complexity` and `--all`, and the `analyze.*` configuration keys, now choose the parts of the report. They used to have no effect.
- `gosqlx stats -o FILE` and `gosqlx config show -o FILE` write to the file instead of standard output.
- Formatting ClickHouse SQL keeps the order of `LIKE`, `EXCEPT`, `REPLACE` and
  `APPLY` after `*`. The server applies them in the order written, so
  `* APPLY (sum) REPLACE (1 AS a)` returned other values after formatting, and
  `* EXCEPT ('a') EXCEPT ('b')` lost its first pattern. Disjoint lists still share one
  wildcard for column lineage and translation.
- A ClickHouse column named `check` is read as a column, not as a constraint, and
  keeps its lower case even with an inferred type.
- Formatting or translating to ClickHouse keeps quotes around `"inf"` and
  `"nan"`, which are numbers without them. Formatting also keeps quotes around
  names with letters outside ASCII, which the server rejects without them.
- `JOIN ... USING (key)` accepts column names that are non-reserved keywords, such
  as `key` and `value`, in every dialect.
- Documentation: add the v1.21 upgrade section, fix the MCP guide's curl examples (they now create a session) and sample responses, VS Code setting names, the package READMEs, `SUPPORT.md`, and outdated statements in the website articles.
- MCP: the `analyze_sql` description no longer says its steps run concurrently, and the `format_sql` `indent_size` description names the 0-16 integer limit.
- Documentation matches v1.20.0 again: the examples in `docs/` compile, the pages in `docs/api/` list the functions and types that exist, invented settings are gone from the troubleshooting, usage and CLI guides, and unsourced speed figures are replaced by links to the measured benchmarks.
- The migration guides from pg_query, SQLFluff and JSQLParser are rewritten. They no longer say that normalization, fingerprinting, linting and SQL generation are missing.
- The SQL formatter tutorial (`examples/tutorials/02-sql-formatter`) no longer drops `INSERT` values, `UPDATE` assignments or joins, and it keeps comments.
- Documentation pages on gosqlx.dev show the date they last changed instead of the date of the deploy.
- Preserve dots inside quoted wildcard EXCLUDE names in Snowflake and retain ClickHouse LIMIT BY and MariaDB ROWS EXAMINED after parenthesized set operands.
- Exclude SELECT aliases referenced by QUALIFY from extracted column names, as for HAVING.
- Editor completion at the end of a line filters by the word being typed. It ignored the typed letters there and offered the first 100 keywords. Hover at the end of a line now finds the word too.
- The language server applies `gosqlx.format.indentSize` and `gosqlx.format.uppercaseKeywords`, at startup and when they change. The VS Code extension sent both, but the server ignored them.
  - Turning `uppercaseKeywords` off writes keywords in lowercase.
  - `indentSize` is now unset by default, so the editor's tab size still applies unless you choose a value. The settings page showed a default of 2 that had no effect.
  - Both are window settings, because one server formats all folders.
- `gosqlx.validation.enable` now works. Turning it off clears and stops syntax and lint diagnostics, without a restart. Other LSP clients can send `validation.enable` too.
  - In VS Code it is now a window setting, like `gosqlx.lintProfile`, because one server serves all folders.
  - If you had set it to `false`, diagnostics now disappear.
- A syntax error at the end of the input names that position instead of line 0, column 0.
- `gosqlx validate` and `gosqlx parse` fill in `code` in their JSON errors, such as `"code": "E2002"`. It was documented but always missing, because the lookup did not see through wrapped errors.
  - `type` follows the code, so a few errors that were reported as `tokenization` because of their wording are now `parsing`.
  - `errors.ExtractErrorCode` and `errors.ExtractLocation` accept a wrapped `*errors.Error`.
- Formatting keeps a reserved word that was written bare as a column name in INSERT, UPDATE SET, ON DUPLICATE KEY UPDATE, MERGE, USING, key and index column lists (`offset`, `end`, `first`, `last`). It used to write `"offset"`, which is a string in MySQL and a different, lower-case column in Oracle and Snowflake.
- Formatting keeps a comment next to a table that has an alias with `AS`, as in
  `FROM /* c */ t AS u` and `FROM t /* c */ AS u`. It moved to the start of the
  statement.
- Formatting a line comment that holds a lone carriage return no longer turns the text after it into SQL: `-- a\rDROP TABLE t` was written as a comment followed by a `DROP TABLE` statement. The carriage return is now written as a space, also in `#` comments.
- Formatting keeps a bare keyword after a quoted qualifier or in the middle
  of a three-part name. Adding quotes to `Key` in `"Q".Key` selected another
  column where unquoted names change their letter case.
- Formatting Snowflake SQL keeps the space between a stage path ending in a
  slash and its alias, including before `MINUS`. Previously `@stage/in/ s`
  became `@stage/in/s`, which is another path.
- Formatting or translating to ClickHouse adds `AS` before ambiguous table
  aliases. For example, `t AS "any" LEFT JOIN u` became `t any LEFT JOIN u`,
  which is an `ANY LEFT JOIN`. The formatter keeps the quotes around `"any"`
  so the parser can read it back. Other affected aliases include `all`,
  `asof`, `semi`, `anti`, `global`, `local`, `paste`, `sample`, `format`,
  `parallel`, `similar`, and bare `settings` and `window`.
- ClickHouse function arguments named `distinct` or `all` are columns when a
  comma or a closing parenthesis follows. Formatting preserves these names
  in calls such as `sum(distinct)` and `trim(distinct)`. Lint rule L007
  leaves them alone.
- PostgreSQL, Redshift and DuckDB line comments end at a lone carriage
  return. Formatting and splitting now keep the SQL that follows, including
  filters such as `WHERE customer_id = 17`.
- ClickHouse lint rule L007 preserves the case of column names before
  multiplication and the alias in `SELECT 1 AS materialized`.
- The CLI reads the configuration file named by `GOSQLX_CONFIG` instead of searching for `.gosqlx.yml`, so the GitHub Action's `config` input now takes effect. `--config` and `--file` flags still take precedence.
- `lint --auto-fix` no longer changes whitespace inside string literals and quoted identifiers: rules L001, L002, L003 and L010 skip multi-line strings, dollar-quoted strings, backtick and bracket names and backslash-escaped quotes, and report nothing there. Those fixes return content with an unterminated string unchanged, as L007 does.
- L021 no longer reports `a.id = 1 OR b.id = 2 OR a.id = 3` as a chain on one column.
- L008 no longer reports commas inside comments and multi-line strings.
- A severity override in `pkg/linter/config` no longer makes L007 forget the dialect.
- MariaDB `JSON_ARRAYAGG` with `ORDER BY` or `DISTINCT` now becomes `JSON_AGG` in PostgreSQL, as the plain call already did. It was copied before, and PostgreSQL's `JSON_ARRAYAGG` leaves out null elements that MariaDB keeps.
- The CLI applies `validate.security.max_file_size` from `.gosqlx.yml` to every SQL file it
  reads. Before, the setting was accepted but the limit was always 10 MB.
  - It covers `validate`, `format`, `parse`, `analyze`, `lint` (also `-r`, `--auto-fix` and
    `--security`), `highlight`, `transpile`, `optimize`, `watch` and `action`.
  - It can lower the limit but not raise it above 10 MB, the most the tokenizer accepts.
  - Inline SQL and stdin keep their fixed 10 MB limit.
  - Reading stops at the limit, so a file that grows after the size check is rejected.
- Translate MySQL and MariaDB `TRIM(... FROM ...)` on text to SQLite `TRIM`, `LTRIM` or `RTRIM` for the default space or one plain literal character. The value must be a string literal, `NULL`, or a column or parameter written as `CAST(value AS CHAR)`.
  - The cast is your promise that the value is text; on a `BLOB` the results can differ.
  - Plain `TRIM(value)` is still copied unchanged, so on a `BLOB` it returns text in SQLite.
  - SQLite's collation still applies to the result: letter case, trailing spaces and sort order can differ from MySQL and MariaDB.
- Rendering a manually constructed function call with a nil `*ast.KeywordArgument` now treats it like an empty argument slot instead of panicking.
- MySQL and MariaDB partition definitions accept `ENGINE`, as in `PARTITION p0 VALUES LESS THAN (5) ENGINE = InnoDB`. It was accepted in subpartitions only.
- Python README, also the PyPI page: remove the speed claims, correct sample output, and correct what it says about transpile rewrites, source installs without a wheel and `validate()` exceptions.
- Redshift: `||` and the bitwise operators `#`, `&`, `|`, `<<` and `>>` are read from left to right with one precedence, as in PostgreSQL. `transpile` wrote `5 # 3 << 1` as `5 ^ (3 << 1)` for MySQL, which is another number; it is `(5 ^ 3) << 1` now.
- A MySQL or MariaDB procedure, function, trigger or event whose body is a single `IF`, `CASE`, `LOOP`, `WHILE`, `REPEAT` or `FOR` statement without `BEGIN ... END` parses, and `SplitStatements` keeps it whole. It was a syntax error.
- **More statements in procedure bodies are checked**: PL/SQL `RETURNING ... BULK COLLECT INTO`, `list.EXISTS(i)`, `FORALL ... EXECUTE IMMEDIATE`, assignment to `list(i).field` and `SUBTYPE`; MariaDB cursors with parameters; SQL Server `OPEN`, `FETCH`, `CLOSE`, `DEALLOCATE`, `DECLARE @t AS TABLE` and `DECLARE @c AS CURSOR`. They were reported as not checked, and extraction missed the tables and columns in the PL/SQL ones.
- **Column and table extraction in bodies follows the scope of names**: SQL Server table variables are not tables and `@@ROWCOUNT` and other `@@` variables are not columns (also outside bodies); PL/pgSQL parameters, locals and record fields written with a qualifier (`f.x`, `r.name`) are not columns. Real columns are no longer hidden by the output names of a `LANGUAGE sql` function, by trigger variables such as `tg_op` outside a trigger function, by a quoted local of another case, by a loop variable in its own bounds, or by MySQL cursor and condition names. The time no longer grows with the square of the number of locals.
- **MySQL and MariaDB routines whose first statement has a label with a digit, a long label or a quoted one** (`BEGIN b2: BEGIN ... END b2; ... END`) parse and split as one statement; the text after the inner `END` was a syntax error.
- **Statements right after `BEGIN`, `THEN`, `ELSE` or `LOOP` in a PL/pgSQL, PL/SQL or MySQL body are checked** like those after a `;`: `COMMIT`, `CALL p(1)`, `ANALYZE t` and other utility statements in that place were reported as not checked. So were MySQL `SET NAMES`, `SET TRANSACTION` and `SET SESSION name = value`, PL/SQL `GOTO` and MySQL routines with `COMMENT "text"`.
- **Column extraction no longer lists PL/SQL cursor attributes and exception names**: `SQL%ROWCOUNT`, `c%NOTFOUND` and `WHEN NO_DATA_FOUND OR TOO_MANY_ROWS` name no columns.
- **The formatter keeps the delimiters of a table name that starts with `@`**, such as SQL Server `DELETE FROM [@t]` or Snowflake `SELECT * FROM "@s"`. Without them the statement names a table variable or a stage instead of the table.
- **A MySQL or MariaDB condition handler whose statement is an `IF`, `WHILE` or `REPEAT`** (`DECLARE CONTINUE HANDLER FOR NOT FOUND IF ... END IF;`) no longer ends the procedure at the inner `END`: `SplitStatements` split it there, and parsing failed.
- **Column extraction lists the columns a MySQL trigger assigns** (`SET NEW.cost = ...`).
- `gosqlx validate --output-format sarif` gives the line and column of each error instead of always line 1. Columns, also those of unchecked procedural statements, count UTF-16 code units instead of bytes, and the run says so in `columnKind`. Errors without a position stay on line 1.
- `schema.LoadCatalogFromDDL` and `LoadCatalogFromAST` follow `USE schema_name`, as documented, and keep a quoted table name with a dot (`"s.t"`) apart from `s.t`.
- `transpile --schema` reads the type of a function from the source statement, before the target spells it in another way, and knows about 80 more functions. A division of `YEAR()`, `DATEPART()`, `IF()`, `DECODE()`, `LAG()`, `CHARINDEX()` and others now keeps or drops its fraction as in the source.
- `DIV0(a, b)` from Snowflake keeps its fraction in databases that divide whole numbers as whole numbers.
- `DATEPART()` from SQL Server is an integer in PostgreSQL, so `DATEPART(month, d) / 5` drops its fraction there too.
- `ScopedCatalogValidator` and `ValidateQueryScoped` no longer report errors for valid `GROUP BY` ordinals and SELECT aliases (also inside `ROLLUP`, `CUBE` and `GROUPING SETS`), `GROUP BY ALL`, the date part of `DATEDIFF`/`DATEADD`/`DATEPART`, or `CURRENT_TIME`, `CURRENT_USER` and other functions written without parentheses. A `GROUP BY` position outside the select list is now reported.
- Security scan: negated and grouped constants are recognised as always true, so `OR NOT FALSE`, `OR NOT 1=2`, `OR !0` and `OR (1=1 AND 2=2)` are CRITICAL, and `DELETE FROM t WHERE 1=1 AND 2=2` is reported like `WHERE 1=1`. `ScanSQL` also reports `OR (1)`, as `Scan` already did, and prefers a CRITICAL tautology over a weaker one earlier in the same statement.
- Snowflake lambdas with types in a parenthesized parameter list, such as
  `REDUCE(a, 0, (acc INT, x INT) -> acc + x)`, now parse and format.
- SQLite to PostgreSQL translation uses the output column position when an `ORDER BY` key would lose its alias through case folding or could match duplicate output names (#1149). The first explicit alias takes precedence over an individually projected input of the same name.
- `gosqlx validate` reports where an error is in the file, not in its statement, for scripts it can only check statement by statement (more than 1,000,000 tokens). This corrects the text message and the JSON `position`. "starting at line" now names the line the statement starts on, not the line before.
- `transpile` keeps the unit of `LENGTH()`: MySQL, MariaDB and ClickHouse count bytes, the other databases characters. A limited `DELETE ... ORDER BY LENGTH(s)` could remove another row.
- `SUBSTR`, `LEFT`, `RIGHT`, `LPAD`, `RPAD`, `REVERSE` and `POSITION` count characters in ClickHouse output (`substringUTF8` and others). They cut non-ASCII letters apart.
- A limited `UPDATE` or `DELETE` for SQLite selects its rows by `_rowid_`. A column named `rowid` hid the row identifier, so more rows could change.
- `GROUP_CONCAT(DISTINCT n ORDER BY n)` for PostgreSQL sorts numbers as numbers, and `GROUP_CONCAT(... ORDER BY 1)` sorts by the first argument instead of a constant.
- `x NOT IN (1, NULL)` for ClickHouse no longer returns rows. From ClickHouse, which skips the NULL, the list is written without it; a list of only NULL is refused.
- Shifts for ClickHouse keep the width of the source for negative numbers, computed literals, literals with leading zeros and casts from SQLite.
- `transpile --schema` keeps the whole-number division of a `SUM` over `BIGINT` in PostgreSQL and Redshift, refuses `COALESCE(decimal, 0) / n` from SQLite like `decimal / n`, and a ClickHouse alias matches a name in `QUALIFY` only in the same letter case.
- `B'101'` for SQLite and SQL Server is refused. It was read as a column `B` with an alias. The `TO_CHAR` element `SSSS` (seconds past midnight) is refused; it was read as the seconds twice.
- `transpile` to ClickHouse gives the operand of `<<` and `~` the width of the source, `bitShiftLeft(toInt32(1), 10)`. ClickHouse computed `1 << 10` in 8 bits, so the result was 0 instead of 1024.
- `transpile` keeps the result of three constructs ClickHouse reads differently (#1149): `MD5(x)` and `SHA1(x)`, which return bytes in ClickHouse and BigQuery and hexadecimal text elsewhere, in both directions (`lower(hex(MD5(x)))`, `TO_HEX(MD5(x))`, `UNHEX(MD5(x))`); `INSTR` from Oracle, SQLite and BigQuery, which ignores letter case in ClickHouse, as `position`; and a correlated `(SELECT COUNT(*) ...)` without a matching row, which is NULL in ClickHouse, as `ifNull((SELECT COUNT(*) ...), 0)`.
- `transpile` names the replacement when it refuses MySQL `CAST(x AS SIGNED)` and `UNSIGNED` types.
- `transpile` puts a column `DEFAULT` in parentheses where the target requires them: an expression with `AT TIME ZONE` for PostgreSQL, such as the translation of SQL Server's `DEFAULT SYSUTCDATETIME()`, and any call or operator other than the current timestamp for MySQL. The databases rejected such a `CREATE TABLE`.
- `transpile` writes column types the target lacks as its own, in `CREATE TABLE`, `ALTER TABLE` and `CAST` (#1149): `BOOLEAN` as `BIT` for SQL Server and `NUMBER(1)` for Oracle, `BIGINT` as `NUMBER(19)` for Oracle, PostgreSQL `SERIAL` as an identity column for SQL Server, Oracle, Snowflake and Redshift, SQL Server `MONEY` as `DECIMAL(19,4)` and PostgreSQL `MONEY` as `DECIMAL(19,2)`. PostgreSQL `INT8` becomes `BIGINT` for ClickHouse, where `INT8` holds one byte.
- `transpile` turns the default `0` or `1` of a column that becomes `BOOLEAN` into `FALSE` or `TRUE` for PostgreSQL, Redshift and Snowflake, and maps types in `ALTER TABLE ... ADD` as in `CREATE TABLE`; `ADD ok TINYINT(1)` gave `SMALLINT` there and `BOOLEAN` in `CREATE TABLE`.
- `transpile` keeps the fractional seconds of SQL Server `DATETIME2` and `DATETIME` and of PostgreSQL and Oracle `TIMESTAMP` columns: `DATETIME(6)`, `DATETIME(3)` for MySQL and MariaDB, `DateTime64` for ClickHouse.
- `transpile` translates PostgreSQL and Redshift `COUNT(ALL x)` to BigQuery as
  `COUNT(x)`. `ALL` is the default, and BigQuery's documented syntax does not
  have it.
- `transpile` writes date casts to SQLite as `DATE(x)`, `TIME(x)` or `DATETIME(x)`; `CAST('2024-01-01' AS date)` returned the number 2024 there.
- `transpile` writes `TIMESTAMP` columns and casts for SQL Server as `DATETIME2` / `DATETIMEOFFSET`; `TIMESTAMP` is a row version there.
- `transpile` keeps the time of day of Oracle `DATE` columns and casts: `TIMESTAMP(0)`, `DATETIME`, `DATETIME2(0)` or the target's equivalent.
- A PostgreSQL `timestamptz DEFAULT now()` column becomes `DATETIMEOFFSET DEFAULT SYSDATETIMEOFFSET()` for SQL Server; `CURRENT_TIMESTAMP` there stored the local time as UTC.
- `transpile` keeps the result of functions that two engines have under one name with another meaning. They were copied and returned other rows without an error:
  - `STDDEV(x)` and `VARIANCE(x)` to MySQL and MariaDB are written as `STDDEV_SAMP(x)` and `VAR_SAMP(x)`; the short names are population values there.
  - `LOG(x)` is base 10 in PostgreSQL, Redshift and SQLite and base e in MySQL, SQL Server, BigQuery and ClickHouse; it becomes `LOG10(x)`, `LN(x)` or `LOG(10, x)`. `LOG` with a base gets its arguments in the target's order.
  - `CONCAT` with a NULL argument gives the same result on both sides: `COALESCE(a, '')` for each argument that may be NULL, or `a || b`.
  - `SUBSTR(s, -2)` to PostgreSQL and Redshift returns the end of the text, and a start of 0 or less from PostgreSQL, Redshift and SQL Server returns the start of it.
  - A backslash in a literal `LIKE` pattern escapes, or does not, as in the source: `ESCAPE '\'` is added or the backslash doubled.
- `transpile` from PostgreSQL to ClickHouse no longer refuses `BOOL_AND` and `BOOL_OR`, which ClickHouse has.
- `transpile` to PostgreSQL gives auto-increment columns of more than 32 bits `BIGSERIAL`. `BIGINT UNSIGNED`, `INT UNSIGNED`, `INT8` and wide `DECIMAL` columns became `SERIAL`, which ends at 2,147,483,647. An Oracle `NUMBER` identity column becomes `BIGINT` or `INT`.
- MySQL and MariaDB `SERIAL` becomes `BIGSERIAL UNIQUE` in PostgreSQL and an `INTEGER PRIMARY KEY AUTOINCREMENT` in SQLite. It was copied, which gave a 32-bit column without the unique key, and no numbering in SQLite. `ALTER TABLE ... ADD` translates auto-increment columns too.
- `SUBSTR(s, GREATEST(n, 1))`, which the refusal of a computed start recommends, is accepted for the targets that need a `CASE` around `GREATEST`.
- `MEDIAN` and `LAST_DAY` are translated for PostgreSQL. `LAST_DAY` is translated for SQLite, and `MEDIAN` is refused for SQLite and BigQuery. They were copied to engines that do not have them.
- A fraction as the default of a whole-number column from MySQL or MariaDB, such as `INT DEFAULT (5/2)`, is rounded for SQLite and SQL Server as MySQL does.
- A date text with a time-zone offset in `YEAR`, `WEEK`, `DATEDIFF`, `LAST_DAY` and similar calls from MySQL is refused. MySQL converts it to the time zone of the session, and the translation kept the day as written.
- SQLite `time('2024-01-31')` for PostgreSQL no longer casts a `DATE` to `TIME`, which PostgreSQL rejects.
- The refusal of `QUALIFY` points at the clause, and the one of an `UPDATE` that reads an assigned column says to qualify the columns of a subquery.
- `GREATEST` and `LEAST` become `MAX` and `MIN` in SQLite, which has no functions of those names.
- `transpile` parenthesizes the argument of `ISNULL(x)` written as `x IS NULL` for SQLite, so `ISNULL(a OR b)` no longer becomes `a OR b IS NULL`. A ClickHouse alias substituted under an operator (`a OR b AS x, NOT x`) is parenthesized too.
- `transpile` of `UPDATE` and `DELETE` with `LIMIT`, `ORDER BY` or `TOP` to PostgreSQL selects rows by `(tableoid, ctid)`. With `ctid` alone, `LIMIT 2` could change more than two rows of a partitioned or inherited table.
- `transpile` keeps the meaning of `LOCALTIME`, with or without parentheses or a precision (#1149). In MySQL and MariaDB it is a date and a time, in PostgreSQL, Snowflake and ClickHouse the time of day alone. It becomes `LOCALTIMESTAMP` from MySQL and MariaDB to PostgreSQL, Snowflake, ClickHouse and Oracle, and `CURRENT_TIME` from PostgreSQL, Snowflake and ClickHouse to MySQL and MariaDB. The name was copied before, which lost or added the date.
- Quote reserved words in the `SET` and `INSERT` column lists of `MERGE`, such as `[key]` for SQL Server, and read keywords such as `KEY` in that `INSERT` list.
- Keep a bare alias such as `AS key` bare for Oracle and Snowflake. Quoted in lower case it was not the `x.key` that referred to it.
- `transpile` writes `N'...'` as `'...'` outside SQL Server and Oracle. PostgreSQL reads `N'a '` as `character` and drops its trailing blank, so a query returned other text without an error; SQLite, Snowflake, BigQuery, Redshift and ClickHouse cannot read the prefix, so the statement was refused.
- `transpile` drops the length unit of Oracle's `VARCHAR(20 BYTE)`, `VARCHAR(20 CHAR)` and `CHAR(4 CHAR)` for PostgreSQL, MySQL, MariaDB, SQL Server and ClickHouse, as it does for `VARCHAR2` (#1149). `CHAR(4 BYTE)` was copied to MySQL, MariaDB and ClickHouse, which cannot read it; it is refused there as for PostgreSQL, and SQL Server gets `CHAR(4)`.
- `transpile` from MySQL or MariaDB writes `STD(x)` and `STDDEV(x)` as
  `STDDEV_POP(x)`, and `VARIANCE(x)` as `VAR_POP(x)`, for PostgreSQL, Redshift,
  BigQuery, Snowflake, Oracle and ClickHouse, and as `STDEVP(x)` and `VARP(x)`
  for SQL Server. They were copied unchanged. Except in SQL Server and
  ClickHouse, those engines read `STDDEV` and `VARIANCE` as the sample
  functions, so the query returned a different number without an error.
- `transpile` keeps a quoted column named `current_date` for SQL Server and Oracle (#1149). From MySQL, MariaDB, ClickHouse and BigQuery to either, and from SQL Server to Oracle, it was replaced with today's date.
- `transpile` keeps the quotes of a name that only the target database reserves (#1149). `` SELECT `date` FROM t `` from MySQL to Oracle gave the bare `date`; it now gives `"date"`. The same holds for every place a name can stand, `[rank]` to MySQL, `` `external` `` to SQL Server and `[window]` to PostgreSQL. The other targets are covered too. A name written bare that Oracle reserves is still refused.
- `format` keeps the quotes of words that the MySQL, MariaDB and SQLite releases of today reserve and its lists lacked, such as `qualify`, `vector` and `raise`.
- A quoted `"window"`, `"qualify"`, `"settings"`, `"match_recognize"` or `"minus"` is read as an alias, not as the start of a clause.
- `reset` and `auto_increment` are read as column and table names; no database reserves them.
- `transpile` to SQL Server writes functions it does not have as the T-SQL expression with the same result, where there is one. They were copied and failed with "is not a recognized built-in function name". Examples: `CEIL` to `CEILING`, `LN` to `LOG`, `CURDATE()` to `CAST(GETDATE() AS DATE)`, `LAST_DAY` to `EOMONTH`, `STDDEV_POP` to `STDEVP`, PostgreSQL `trunc(x, 2)` to `ROUND(x, 2, 1)`, `strpos(s, 'x')` and `LOCATE('x', s)` to `CHARINDEX('x', s)`, MySQL `HOUR(x)` to `DATEPART(hour, x)` and ClickHouse `uniqExact(x)` to `COUNT(DISTINCT x)`.
- `transpile` to SQL Server no longer changes the result of two functions both sides have. The one-argument `log(x)` of PostgreSQL and SQLite is base 10 and becomes `LOG10(x)`; `LOG(base, x)` becomes `LOG(x, base)`. `POWER(x, y)` of MySQL, MariaDB, SQLite, Snowflake and ClickHouse computes in floating point and becomes `POWER(CAST(x AS FLOAT), y)`; copied, `POWER(2, -1)` gave 0.
- Translate `SUBSTR` / `SUBSTRING` with a start that is only known when the query runs. PostgreSQL, Redshift and SQL Server count the positions before the string, and the other engines count a negative start from the end, so the copied call gave other text on the rows with a start below 1. The start is now written in a `CASE`, as in `SUBSTR(s, CASE WHEN n < 1 THEN 1 ELSE n END)`. A start that is never below 1, such as `INSTR(s, 'x') + 1`, is kept.
  - A negative start further from the end than the string is long is translated too, as is MySQL and MariaDB `MID`.
- Translate a computed length of `SUBSTR`, `LEFT` and `RIGHT` that is below 0 on some rows. MySQL and Snowflake return an empty string for it, SQLite the characters before the start, PostgreSQL's `LEFT` and `RIGHT` leave characters out, and `SUBSTR` in PostgreSQL reports an error. `transpile` copied the call. `SUBSTR(s, 1, LOCATE(',', s) - 1)` from MySQL now returns `''` on PostgreSQL when there is no comma, as in MySQL.
- Write `LEFT` and `RIGHT` as `SUBSTR` for SQLite and Oracle, which have neither.
- `transpile` writes these in a form the target reads instead of copying them (#1149):
  - `FILTER (WHERE)` on `COUNT`, `SUM`, `AVG`, `MIN` and `MAX`, `IF`, `multiIf`, `countIf` and `COUNT_IF` as `CASE`.
  - `IS [NOT] DISTINCT FROM` as `<=>` (MySQL, MariaDB), `DECODE` (Oracle) or `EXISTS` with `EXCEPT` / `INTERSECT` (SQL Server).
  - Boolean columns as conditions and conditions as values for SQL Server and Oracle.
  - MySQL `->` and `->>` as `JSON_EXTRACT` and `JSON_UNQUOTE` for MariaDB.
  - `MATERIALIZED` and `NOT MATERIALIZED` CTE hints are dropped where the target has none and the body calls no volatile function.
  - Named windows written inline, `SUBSTRING ... FROM ... FOR` and Oracle `SUBSTR`, recursive CTEs without `RECURSIVE`, and column clauses in Oracle's order.
  - `ON DELETE RESTRICT`, `ADD COLUMN`, `BEGIN`, `USE DATABASE`, `ANALYZE`, `DEFAULT VALUES`, identity columns where they behave alike, and `UPDATE` / `DELETE` without `WHERE` for ClickHouse.
  - Reserved words used as names or aliases are quoted for MySQL, MariaDB, SQL Server and Oracle (aliases).
- `transpile` writes these in a form the target reads instead of copying them (#1149):
  - `UPDATE ... FROM` as `UPDATE t, u SET ...` (MySQL, MariaDB), and with an alias as `UPDATE x ... FROM t x, u` (SQL Server).
  - Oracle's `NUMBER`, `VARCHAR2`, `CLOB`, `BLOB`, `RAW`, `BINARY_FLOAT` and `BINARY_DOUBLE`, MySQL's `DATETIME`, Snowflake's timestamps and `VARCHAR` without a length as the target's type.
  - `DATEDIFF`, `DATE(x)`, `POSITION`, `SUBSTR`, `ROUND(x)`, `TRIM(LEADING | TRAILING FROM x)`, `GROUPING(a, b)` and `COUNT_BIG` for SQL Server or Oracle, or from them.
  - `bool_and`, `bool_or` and `every` as `MIN` and `MAX`, and SQLite's `max(a, b)` and `min(a, b)` as `GREATEST` and `LEAST` (MySQL, MariaDB).
  - Ranking functions without `ORDER BY` in their window (SQL Server, Oracle), `SELECT a, *` (MySQL, MariaDB), `(a, b)` in a join, MySQL's row alias in `ON DUPLICATE KEY UPDATE` and `TABLE t` (MariaDB), and sequence calls (MariaDB).
  - Reserved words used as the name of a CTE or of the table a statement changes are quoted.
- `transpile` writes these forms in the spelling the target reads instead of copying them (#1149):
  - `INTERVAL 30 DAY` and `INTERVAL '30 days'` are converted into each other.
  - `CURRENT_TIMESTAMP()`, `CURRENT_DATE()` and the other date and time keywords lose their empty parentheses for PostgreSQL, SQLite, Oracle and SQL Server. `CURRENT_DATE()` becomes `TRUNC(CURRENT_DATE)` for Oracle and `CAST(GETDATE() AS DATE)` for SQL Server, as `CURRENT_DATE` already did.
  - `CURRENT_DATE() - 1` from Snowflake and ClickHouse is date arithmetic for every target, as `CURRENT_DATE - 1` already was.
  - `'2024-02-28' - INTERVAL 1 DAY` from MySQL and MariaDB casts the string to a date for PostgreSQL, which read it as an interval.
  - `SET t.a = 1` in a single-table `UPDATE` loses its qualifier for PostgreSQL and SQLite, and in `MERGE` for PostgreSQL.
  - MySQL `JSON_OBJECTAGG(k, v)` and `JSON_ARRAYAGG(x)` become `JSONB_OBJECT_AGG` and `JSONB_AGG` for PostgreSQL. From MariaDB, which keeps repeated keys, they become `JSON_OBJECT_AGG` and `JSON_AGG`.
  - `MERGE ... ON` gets the parentheses Oracle requires, `WHEN MATCHED AND c THEN UPDATE ...` and `WHEN NOT MATCHED AND c THEN INSERT ...` become Oracle's `UPDATE ... WHERE c` and `INSERT ... WHERE c`, and a `THEN DO NOTHING` that is the last clause of its kind is left out for Oracle and SQL Server.
  - Ranking functions, `LAG` and `LEAD`, which ignore the window frame, lose it for MariaDB, SQL Server and Oracle. SQL Server and Oracle reject a frame there, and MariaDB does on all but `LAG` and `LEAD`.
  - A window `RANGE` with an offset keeps its single sort key for MySQL and MariaDB; the `CASE` key for the `NULL` order made the statement fail.
  - `CREATE SEQUENCE s AS BIGINT` loses the type for MariaDB, and the statement in `EXECUTE IMMEDIATE '...'` is translated for MariaDB.
  - SQL Server `WHEN NOT MATCHED BY TARGET` becomes `WHEN NOT MATCHED` for other targets.
  - For SQLite, `SUBSTRING(s FROM 2 FOR 3)`, `ISNULL(x)` and `REPLACE t SET a = 1` use SQLite's own forms.
- `transpile` keeps the order of `STRING_AGG(x, ',' ORDER BY k DESC)` and similar aggregates for MySQL. MySQL 8.4 gave the wrong direction to the key after the added NULL key when the column is `NOT NULL`.
- `transpile` keeps the rounding of a cast to an integer when the operand shows a fraction: `CAST(3.7 AS INT)` is 3 in SQL Server, SQLite and ClickHouse and 4 in the other engines.
- `transpile` writes the fields of a date (`YEAR(d)`, `MONTH(d)`, `QUARTER(d)`, `DAYOFWEEK(d)`, `WEEKDAY(d)`, `EXTRACT(DOW FROM d)`) in the target's form, with the source's first day of the week. They were copied.
- `transpile` writes MySQL and MariaDB `CAST(x AS CHAR)` as a type without a length limit. `CHAR` is one character in PostgreSQL and Oracle and 30 in SQL Server.
- `transpile` puts a default on a `TEXT`, `BLOB` or `JSON` column in parentheses for MySQL, which rejects it otherwise.
- `transpile` between MySQL and MariaDB copies date arithmetic, `DATE_FORMAT` and `CURDATE()` as written, and no longer refuses intervals such as `INTERVAL '1:30' HOUR_MINUTE`.
- `transpile --schema` reads the output of `pg_dump`, treats `public.t` and `t` as one table, follows `ALTER TABLE`, `DROP TABLE`, renames and views, knows the types of more functions, and reports a file without tables as an error. Such files were ignored without a word.
- `transpile` writes the current UTC time of MySQL (`UTC_TIMESTAMP()`, `UTC_DATE()`, `UTC_TIME()`), SQL Server (`GETUTCDATE()`, `SYSUTCDATETIME()`) and Oracle (`SYS_EXTRACT_UTC(SYSTIMESTAMP)`) in the target's form, and `NOW(6)` as `CURRENT_TIMESTAMP(6)`. They were copied to engines that do not have them.
- Write column types and casts for BigQuery, Redshift and Snowflake as types those warehouses have. MySQL `UNSIGNED` and `AUTO_INCREMENT`, SQL Server `DATETIME2` and most other vendor types were copied unchanged. `INT UNSIGNED AUTO_INCREMENT` is now `BIGINT GENERATED BY DEFAULT AS IDENTITY (1,1)` in Redshift, `DATETIME2(3)` is `DATETIME` in BigQuery, and `TEXT` is `VARCHAR(MAX)` in Redshift, where `TEXT` holds 256 bytes. The CLI guide has the table.
- List every column type a statement is refused for, together with the other refusals, instead of only the first type.
- SQL Server `ALTER PROC` parses; only `ALTER PROCEDURE` did.
- `transpile` refuses SQL Server `CREATE PROC` where it refuses `CREATE PROCEDURE`. The short spelling was copied unchanged into the target dialect.
- A SQL Server procedure body may start with `;` (`AS ;WITH c AS (...) SELECT ...`).
- In SQL Server, `BEGIN;` opens a block when an `END` closes it, so `CREATE PROC p AS BEGIN; SELECT 1; END` and `WHILE 1 = 1 BEGIN; BREAK; END` parse, and `SplitStatements` keeps them whole. `BEGIN;` was read as the start of a transaction, which T-SQL writes `BEGIN TRAN`.
- Formatting a SQL Server procedure or trigger keeps the `;` right after `AS` where the body starts with a `BEGIN ... END` block and goes on after it. Without it the text would split after the `END`, so `format` refused such a definition.
- GitHub Action: the annotation for an invalid file points to the right path when
  the name holds spaces or other special characters.
- `optimize`, `lint` and `format` no longer slow down sharply on long `OR`
  conditions. `optimize` took 15 seconds for 2,000 conditions on one column
  (OPT-006), and `lint` and `format` also grew with the square of the length.
- Lint rule L021 (`OR` instead of `IN`) reports each `OR` chain once. It used to
  repeat the finding for every `OR` after the second.
- The OPT-007 explanation of `optimize` shows `%` once instead of `%%`.
- `optimize`, and the optimization results of the playground, give the real line
  and column of each suggestion. They said line 1, column 1, whatever the file
  held. Suggestions about a whole statement point at its start.
- The VS Code extension's **Analyze SQL** command uses `gosqlx.dialect`. It ran without it, so it rejected SQL such as SQL Server's `SELECT TOP 5`.
- The VS Code extension honours `gosqlx.performance.collectMetrics`. When it is off, no timings are recorded and earlier ones are discarded.

### Security
- Update `minimatch` from 11.0.10 to 11.0.31 in the VS Code extension and website lockfiles (GHSA-p9q2-3w37-w9wr).
- Error messages no longer show credentials. They quote the source lines around an error, so an unclosed
  quote in `CREATE USER u IDENTIFIED BY 'pw` put the password into every log of the error. Literals after a
  credential word (`PASSWORD`, `IDENTIFIED BY`, `SECRET`, `CREDENTIALS`, access keys, tokens), URL passwords
  and the arguments of calls such as `mysql(...)` and `s3(...)` now appear as asterisks. This also covers
  refusals of the transpiler, which quote part of the statement. A misspelt credential word is not recognized.
- Messages of `pkg/schema` that name a missing table mask the login and signature of a URL used as a table name.
- `gosqlx lint` and `linter.FormatViolation` mask credentials in the line they show, which CI logs keep.
  That includes a password on the line below its `IDENTIFIED BY`. `Violation.Line` stays unmasked. The new `FileResult.FormatViolations`
  uses the whole text to tell what is a credential; `FormatViolation` sees one line, so it hides every string
  that starts a line after the first.
- `gosqlx format` names the position of a literal or comment that it would change, not its text, and security
  scan findings mask credentials in the SQL they quote.
- The language server no longer writes the start of a malformed document notification, with the SQL in it,
  to its log file; it logs the size.
- `integrations/opentelemetry` no longer exports literals: `db.statement` holds the normalized SQL, and a
  failed parse is recorded by its error code and position. SQL with double quotes gets no
  `db.statement` and `db.sql.columns`, since MySQL reads them as strings; the new `InstrumentedParseWithDialect`
  keeps both.

## [1.20.1] - 2027-01-02 — Keep passwords out of messages and logs

Error messages, lint reports, the language server log and OpenTelemetry spans
could show a password or key written in the SQL. They now show asterisks, and
`Normalize` and `Fingerprint` redact more kinds of credentials. If you store
error messages, logs or normalized SQL from statements that set passwords, check
them and change passwords that were written there.

### Behavior changes
- `Normalize`, `NormalizeWithOptions` and `Fingerprint` redact an Oracle password written as a name:
  `IDENTIFIED BY pw REPLACE old` becomes `IDENTIFIED BY ? REPLACE ?`. Stored fingerprints of such statements
  change; other statements keep theirs. The legacy mode is unchanged.
- They also redact the hash in MySQL's `IDENTIFIED WITH plugin AS 'hash'`, which was taken for an alias, and the
  value of SQLCipher's `PRAGMA key` and `PRAGMA rekey` in double quotes or as a name.
- They mask the login and signature of a URL used as a table name (`FROM "https://host/file?sig=..."`).
- They redact the string of Redshift's `CREDENTIALS AS '...'`, and Oracle's further passwords: the list in
  `GRANT CONNECT TO a, b IDENTIFIED BY x, y`, the new one in `ALTER KEYSTORE PASSWORD IDENTIFIED BY x SET y` and
  `CONNECT u/x`.
- `linter.FileResult` has a new unexported field. Code that builds one must name the fields.

### Security
- Error messages no longer show credentials. They quote the source lines around an error, so an unclosed
  quote in `CREATE USER u IDENTIFIED BY 'pw` put the password into every log of the error. Literals after a
  credential word (`PASSWORD`, `IDENTIFIED BY`, `SECRET`, `CREDENTIALS`, access keys, tokens), URL passwords
  and the arguments of calls such as `mysql(...)` and `s3(...)` now appear as asterisks. A misspelt
  credential word is not recognized.
- Messages of `pkg/schema` that name a missing table mask the login and signature of a URL used as a table name.
- `gosqlx lint` and `linter.FormatViolation` mask credentials in the line they show, which CI logs keep.
  That includes a password on the line below its `IDENTIFIED BY`. `Violation.Line` stays unmasked. The new `FileResult.FormatViolations`
  uses the whole text to tell what is a credential; `FormatViolation` sees one line, so it hides every string
  that starts a line after the first.
- `gosqlx format` names the position of a literal or comment that it would change, not its text, and security
  scan findings mask credentials in the SQL they quote.
- The language server no longer writes the start of a malformed document notification, with the SQL in it,
  to its log file; it logs the size.
- `integrations/opentelemetry` no longer exports literals: `db.statement` holds the normalized SQL, and a
  failed parse is recorded by its error code and position. SQL with double quotes gets no
  `db.statement` and `db.sql.columns`, since MySQL reads them as strings; the new `InstrumentedParseWithDialect`
  keeps both.

## [1.20.0] - 2026-12-25 — Typed T-SQL statements and faster parsing

SQL Server `IF`, `WHILE`, `DECLARE`, `SET @v`, `PRINT`, `RETURN`, `THROW`,
`RAISERROR`, `WAITFOR` and `EXEC` now parse to typed AST nodes, with unchanged
statement boundaries, security findings, fingerprints and translations to other
dialects. Quoted names that contain a dot, such as `s."a.b"`, keep their quotes
in every statement that records them. Tokenizing, parsing, linting, formatting,
security scans and LSP completion are faster or allocate less, and the CLI and
MCP server are built with profile-guided optimisation. GoSQLX now requires
Go 1.27.5 or later.

### Breaking Changes
- `ast.Identifier`, `ast.FunctionCall`, `ast.TableModifiers`, `ast.FunctionExtras` and `ast.ForClause` have new fields. Composite literals of these types without field names (`ast.Identifier{"a", ...}`) no longer compile; keyed literals and all other uses are unaffected.
  - Migration: name the fields in such literals: `ast.Identifier{Name: "a"}`.
- The following AST types also gain fields for dotted object names. Use keyed literals when constructing them.
  - `ast.UpdateStatement`, `ast.DeleteStatement`, `ast.ReplaceStatement`, `ast.CreateTableStatement`, `ast.CreateIndexStatement`, `ast.CreateViewStatement`, `ast.CreateMaterializedViewStatement`, `ast.RefreshMaterializedViewStatement`, `ast.DropStatement`, `ast.TruncateStatement`
  - `ast.InsertDialectFields`, `ast.MultiInsertInto`, `ast.LogErrorsClause`
  - `ast.ObjectName`
  - `ast.CallStatement`
  - `ast.CreateTableExtras`, `ast.ViewExtras`, `ast.DropExtras`
  - `ast.ConstraintUsingIndex`
  - `ast.ReferenceDefinition`, `ast.TableConstraint`, `ast.SetClause`, `ast.SetTuple`, `ast.NextValueForExpression`
  - `ast.AlterStatement`, `ast.AlterTableOperation`, `ast.AlterPolicyOperation`
- SQL Server `IF`, `ELSE IF`, `ELSE`, and `WHILE` now parse to `ast.IfStatement` and `ast.WhileStatement`, with typed conditions and statement bodies, instead of verbatim `*ast.UtilityStatement` nodes with `Kind` `"IF"` or `"WHILE"`. `ELSE IF` branches are stored in source order in `IfStatement.Branches`; a final `ELSE` is stored in `IfStatement.Else`.
  - Migration: code that type-switches on `*ast.UtilityStatement` for conditionals should handle the new types, or use `ast.StatementKind`, which returns `IF` or `WHILE` for either form. `(*ast.AST).HasOpaqueTSQL` reports utility leaves below a typed conditional. Both nodes retain the verbatim form's source text in `Text`; the security scanner scans nonempty `Text` once without descending, preserving its findings. Hand-built nodes with empty `Text` are traversed normally.
  - Top-level statement and batch boundaries remain unchanged. A condition that cannot be fully typed, a body whose boundary cannot be established safely, or a conditional that reaches the parser's recursion limit falls back to the verbatim form. A typed body can still contain utility statements, and typed enclosing nodes can retain fallback statements as opaque leaves. Other dialects are unaffected.
- In SQL Server, `DECLARE`, `PRINT`, `RETURN`, `THROW`, `RAISERROR`, `WAITFOR DELAY|TIME`, and `EXEC`/`EXECUTE` can now produce `*ast.DeclareStatement`, `*ast.PrintStatement`, `*ast.ReturnStatement`, `*ast.ThrowStatement`, `*ast.RaiserrorStatement`, `*ast.WaitForStatement`, and `*ast.ExecStatement` respectively. Local variable and cursor assignments now produce `*ast.SetVariableStatement` when fully represented. This applies at the top level and inside blocks, TRY/CATCH, IF and WHILE.
  - Migration for type switches on `*ast.UtilityStatement` or `*ast.SetStatement` is to handle the corresponding typed nodes as well. Use `ast.StatementKind` for a stable kind across both representations, including the distinction between standalone `EXEC` and `EXECUTE`. Read the assignment target from `SetVariableStatement.Variable` and its expression or cursor from `Value` or `Cursor`. All eight structs gained a `Text string` field containing the previous verbatim text. Use keyed struct literals.
  - Statement and batch boundaries are unchanged. A partial parse, a recursion limit or a spelling the typed writer cannot preserve leaves the original node in place. Variable assignments fall back to `*ast.SetStatement`, other leaves to `*ast.UtilityStatement`. SET options, routine definitions, cursor operations and other dialects are unchanged.

### Changed
- The CI A/B perf gate is now enforced: a regression fails the `A/B perf gate` check, which reports on every pull request (skipped when no measured path changed) so it can be made required.
  - Instructions/op compares the minimum of each arm's samples (now five per case) instead of the median: counter noise only adds instructions, and a noisy median of three made PR #1104 look like a 6.7% instruction regression.
  - An instructions/op rise is not a regression when the benchmark timing the same workload is significantly faster (table lookups or branchless code can retire more instructions and still run faster); the report shows it as `+instructions (faster)`.
  - Accepting a regression takes the `perf-regression-accepted` label plus a `Perf-regression-accepted: <reason>` line in the PR description. Adding or removing the label re-runs the gate (a new `perf-gate-label.yml` workflow; on fork PRs a maintainer re-runs it by hand), so removing the label turns an accepted regression back into a failure.
  - Manual runs (gate with explicit revisions, the full matrix, profiles) moved to a separate `perf-dispatch.yml` workflow, so a dispatched run can never report, or satisfy, the required `A/B perf gate` check.
  - A regression adds CPU profiles of the regressed benchmarks to the artifact, and a nightly regression on main opens or updates a tracking issue.

### Performance
- `ast.Walk` and `ast.Inspect` no longer allocate a child slice per visited node: a traversal reads children into one pooled buffer, so walking a parsed tree makes no allocations and runs 30-49% faster (`BenchmarkWalk`, `BenchmarkInspect`). Traversal order, `Visit(nil)` calls, pruning, error handling and the in-place child pointers are unchanged. Everything built on them benefits: the AST security scan allocates 70% fewer objects and 59% fewer bytes and runs 12% faster (`BenchmarkScanASTRW`), legacy fingerprinting allocates 32% fewer objects (43% on complex queries), linter rules L022 and L029 allocate 40% fewer objects, a full lint pass 8% fewer bytes, and a PostgreSQL-to-MySQL transpile 10% fewer bytes.
- `AST.UncheckedStatements` reuses a pooled visited set and child buffer: it no longer allocates on trees without unchecked statements and runs 57% faster on a medium query.
- Formatting statements with comments inside them is faster and allocates far less: the formatter now matches source tokens to rendered tokens by case-folded 64-bit hashes, confirmed exactly, instead of building upper-cased string keys and maps for every token (real-world MySQL statements with inner comments: 32-42% less time, 68-71 fewer allocations per statement; output unchanged).
  - The source-case pass that keeps identifier spellings is about 11% faster on the common no-change path.
- Add a source-case oracle test and a fuzz target for the formatter's source-spelling restore pass, checking every corpus statement in five case variants, eleven dialects and nine format modes. Formatter output and timing are unchanged; the restore pass accounts for 12.3% of formatting time on source as written and 21.2% on lowercase source.
- Recover most of the v1.19.0 parse slowdown at default GC settings. The engine reserved-word sets and the CREATE TABLE / CREATE INDEX option tables are now built on first use, and the word sets hold no pointers. Before, both were built when the package loaded and stayed live, so every garbage collection had to scan them again. A program that imports only the parser now has about 154 KB of heap for the GC to scan, down from 377 KB. `BenchmarkPerformanceBaseline` with `-cpu 1` is 2.8-3.9% faster: SimpleSelect 410 → 396 ns/op, CTE 765 → 741 ns/op, INSERT 519 → 499 ns/op. GC CPU per SimpleSelect parse falls from about 53 to 43 ns. Time with the GC off and allocations per operation are unchanged.
  - A new test keeps the heap that stays live after start-up under a budget, so growth of this kind fails CI instead of going unnoticed.
  - `scripts/perf/ab.sh -M` reports every benchmark twice, at default GC and with the GC off (`GOMEMLIMIT=1GiB`), along with the difference as GC cost per op. This separates heap kept live across collections from slower code.
- Speed up linting and cut its memory use without changing any findings. `Linter.LintString`, `gosqlx.Lint` and `gosqlx.LintWithDialect` now reuse the shared node list between calls, rule L007 (keyword case) looks keywords up without hashing strings, and rules L022 and L029 no longer allocate per `SELECT`. On the real-world corpus, linting a statement is about 10% faster in most dialects, allocates 32-36% fewer bytes and 16-19% fewer objects. L007 is about 31% faster, and L022 and L029 make about 37% fewer allocations.
  - Rules must not keep the `Context.Nodes()` slice after `Check` returns, as already documented: `LintString` now clears and reuses its backing array.
- LSP completion builds its list with about a third of the memory and in about half the time: up to 100 items are collected directly and keyword and snippet labels are case-folded once at startup instead of on every request (8 KB and 4 allocations per request, down from 24 KB and 11; about 55-60% faster). The items, their order and the incomplete flag are unchanged.
- LSP diagnostics take syntax and tokenizer error positions from the structured error instead of matching them in the message text, so building diagnostics for a document with many errors is about 74% faster and allocates about 14% less. Positions and messages are unchanged.
- `gosqlx.Parse`, `ParseBytes`, `ParseWithContext`, `ParseWithDialect`, `ParseMultiple`, `ValidateMultiple`, `ParseTree`, `parser.Validate*`, `parser.ParseBytes`, `parser.ParseWithDialect` and the `transform` parse helpers no longer copy every token into a second parser-owned buffer before parsing: the parser now normalises the tokenizer's own buffer in place. End-to-end `gosqlx.Parse` is 8-13% faster on the portable benchmark queries (geomean -10%) and `ParseWithDialect` is 8-10% faster on medium real-world scripts in every dialect except Oracle, which keeps the copy for its SQL*Plus execute-line handling. Allocations, parse results and errors are unchanged.
- Parse SELECT, CTE and FROM lists faster by skipping dialect-only checks other dialects never need: the Snowflake stage, ClickHouse INTO OUTFILE and keyword CTE name, MariaDB PROCEDURE, MySQL LOCK IN SHARE MODE, Oracle ORDER SIBLINGS BY and MINUS checks now cost one inline dialect test, JOIN and set-operator detection use constant-time token-type sets, and a SELECT that ends after GROUP BY / HAVING or LIMIT skips the trailing clause probes. With GC off on one CPU, the CTE baseline benchmark is 3.2% faster, SimpleSelect 3.3%, WindowFunction 2.3%, ComplexQuery 1.6% and INSERT 0.7%, with allocations unchanged. Parse results are unchanged.
- The `gosqlx` CLI and the `gosqlx-mcp` server are now built with profile-guided optimisation: a merged CPU profile of the gated benchmark suite is committed as `cmd/gosqlx/default.pgo` (and an identical `cmd/gosqlx-mcp/default.pgo`), so `go build`, `go install ...@version`, the container image and the VS Code extension binary apply it automatically, and the Python wheel's C library is built with it. Measured against `main` (interleaved, 10 runs each, one CPU, GC off), the library code in a PGO build is 6.0% faster on the geometric mean of 82 gated benchmarks: parsing 3-11% (fresh-goroutine parses 10-16%), tokenizing 11-13%, linting 1-4%, security scanning 3-7%, with up to 14% fewer allocations on the real-world parse benchmarks; `perfdriver` e2e/join is 10% faster. The binaries grow about 3%, and PGO inlining enlarges parser stack frames, so about 4% of real-world statements need one extra stack growth on a fresh goroutine (see docs/ARCHITECTURE.md). The playground WASM stays without PGO. Regenerate the profile with `task pgo:refresh` or the new `pgo-refresh` workflow.
- `gosqlx-mcp` runs its garbage collector at `GOGC=400` when `GOGC` is unset, and when `GOMEMLIMIT` is unset it caps the heap at 85% of the container's cgroup v2 memory limit. CPU per stdio tool call drops 10-13% at 4 CPUs and 3-6% at 1 CPU (11-15% at 4 CPUs together with PGO), for about 13 MB more resident memory (35 MB instead of 23 MB over a 400,000-call soak). Setting `GOGC` or `GOMEMLIMIT` overrides either default; the CLI and the library keep Go's defaults.
- `keywords.DetectDialect` is about 40% faster on short statements and about 50% faster on a 64 KB script (about 260 µs to about 129 µs, roughly 240 to 486 MiB/s), with identical results and zero allocations. The matcher now classifies ASCII bytes with precomputed byte class and flag tables and steps the automaton with premultiplied state offsets; non-ASCII input still takes the rune-decoding path.
- Build structured errors and render their text with far fewer allocations.
  The `pkg/errors` builders (`UnexpectedTokenError`, `ExpectedTokenError`,
  `InvalidSyntaxError`, `WrapError`, the tokenizer builders and the rest) now
  allocate the `Error`, its source context and the help link once instead of
  copying the error for each `With*` step, and `(*Error).Error` writes its text
  into one pre-sized buffer without `fmt`. Error text, fields and help links are
  unchanged. On a failing parse, `gosqlx.Parse` of a mid-statement syntax error
  is about 20% faster with 44% fewer bytes and 55% fewer allocations, and a
  lexical error (an unterminated string) through `gosqlx.Validate` or
  `ParseWithDialect` is about 39% faster with 41% fewer bytes and 76% fewer
  allocations.
- Parse SQL once in the WASM playground `validate` call and in the MCP `validate_sql` and `analyze_sql` tools. They tokenized and parsed the same input two to four times, so on a medium query the playground validate call is about 36% faster with 26% fewer bytes allocated (10.9 µs to 6.9 µs), MCP `validate_sql` is about 30% faster with 23% fewer bytes and 31% fewer allocations (11.6 µs to 8.1 µs), and MCP `analyze_sql` is about 30% faster with 31% fewer bytes and 29% fewer allocations (44 µs to 31 µs), with 25 to 49% less latency under concurrent load. Results and error text are unchanged (Oracle input still takes the separate validate path, because its SQL*Plus execute-line handling differs between validate and parse).
- Encode the WASM bridge's JSON responses (highlight, lint, format, validate, analyze) into the pooled buffer that the parse export already uses instead of growing a fresh one. Highlighting a large query allocates 65% fewer bytes (173 KiB to 61 KiB) and 75% fewer objects (24 to 6), and runs about 20% faster. Lint and format responses allocate 6 to 12% fewer bytes on typical queries.
- Add `BenchmarkTools` and `BenchmarkToolsParallel` for the MCP tool handlers and a `validate_full` operation in `BenchmarkWASMBridge` that measures the playground's real validate call.
- With metrics enabled, parsing on many cores at once stalls less on shared counters. Each operation now records its counters (tokenize and parse counts, durations, bytes, timestamps, and tokenizer pool gets and puts) in a per-core cache line leased from a `sync.Pool`, and `metrics.GetStats` adds them up. The internal pool counters also keep gets and puts on separate 128-byte lines. In a parallel parse of a short `SELECT ... WHERE` query with metrics on, time per parse drops 5% at 4 and 8 cores (632 ns to 602 ns, 720 ns to 681 ns); the counter updates alone drop 66% at 4 cores and 67% at 8. Single-core time per parse rises about 2.5% (1.85 µs to 1.90 µs) for the lease. `Stats` and `GetPoolStats` values are unchanged for single-goroutine use. With metrics disabled (the default), tokenizer pool gets and puts cost the same as before: the enabled check still inlines at each call site and the stripe lease runs only when metrics are on.
  - The striped counters take a fixed 8 KiB once the `metrics` package is loaded, and each of the three internal pool counters grows from 64 to 384 bytes.
  - `Stats.MinQuerySize` and `Stats.MaxQuerySize` are now updated with compare-and-swap, so a new smallest or largest query recorded by concurrent goroutines is no longer lost.
  - `Stats.LastOperationTime` is ordered by the monotonic clock, so a wall-clock step backwards no longer leaves an earlier operation reported as the latest.
- Cut the heap the garbage collector scans on every cycle by a further 80 KB. The parser's utility, ALTER, DESCRIBE and T-SQL word maps and the SQL renderer's reserved-name, constraint-name, keyword-function and type-modifier maps are now switch statements and constants. The transpiler's CREATE TABLE, CREATE INDEX and ALTER TABLE option tables are built on first use, and its type-spelling tables are switches. The parser test binary scans 185 KB after start-up, down from 265 KB. A program that imports only the parser scans 94 KB, down from 154 KB. Parse time and allocations per operation show no consistent change.
  - The init-heap budget test now fails above 224 KiB, down from 320 KiB.
- Speed up `Scanner.ScanSQL` on scripts that contain dollar-quoted bodies or comments: the dollar-quote and comment-view lexers now simulate only the dialect interpretations the input can trigger, skip bytes no interpretation reacts to, and render each distinct comment view once. A 30 KB PostgreSQL script scans about 52% faster (13.8 ms to 6.6 ms) with 69% fewer bytes allocated; a 1 MB script drops from 466 ms to 223 ms. Findings are unchanged.
- Speed up `ScanSQL` pattern checks for time-based, out-of-band and dynamic-SQL payloads (`SLEEP(`, `WAITFOR DELAY`, `EXEC(`, `xp_cmdshell`, `PREPARE ... FROM` and the rest) by matching them with literal-anchored verifiers instead of backtracking regular expressions. Findings, their text and their positions are unchanged. On Apple M4: time-based payloads about 61% faster, out-of-band about 51%, an all-patterns payload about 78%, large 30 KB to 1 MB scripts about 24-27%, and ordinary statement corpora about 7-15%.
- Tokenizing SQL with delimited names (`"Users"`, `` `x` ``) allocates less: the prescan that sizes the token buffers did not count a word that follows `"` or `` ` ``, so every such statement paid a second token-chunk allocation, on the normal parse path too. `BenchmarkTokenizer/QuotedNames`: 5 → 3 allocs/op, 6.36 → 5.20 KiB/op (-18%), 1.28 → 1.15 µs/op (-10%). SQL without delimited names is unchanged. A new test pins that quoting every name adds no allocations.
- Tokenizing is faster, with token output unchanged. Measured against `main` (interleaved, 10 runs each):
  - Scripts larger than about 25 KB, as parsed by `gosqlx.Parse` and the other parse entry points, reuse a shared, zeroed token buffer instead of allocating one per call: 46-54% faster on the real-world script benchmarks, with memory per call down from about 1.4 MB to under 1 KB.
  - Keywords are looked up eight bytes at a time, and the pre-scan and the identifier and whitespace loops do less work per byte: about 10% faster on single statements and on the small and medium real-world inputs, still with no allocations.
  - Non-ASCII identifiers (accented, Cyrillic, CJK, ...) no longer allocate an upper-cased copy for the keyword check (only U+0131 and U+017F can upper-case to a keyword letter): 35-45% faster, and from 150 allocations to none on the mixed-script benchmark query.
- Speed up `transpiler.Transpile` and cut its memory use without changing any output or refusal. The reflective tree walks now reuse their visited-node sets, read node positions without boxing them, and look up per-field walk flags from a table built once per node type. For MySQL, MariaDB and BigQuery sources, the source-rewrite walk is skipped when the SQL has no `"` and no non-ASCII bytes, because it can only act on double-quoted identifiers there. On the real-world corpus, transpiling is about 19% faster overall (29-43% for MySQL and MariaDB sources), allocates about 26% fewer bytes and makes 18% fewer allocations.
- Format typed SQL Server `BEGIN ... END`, `BEGIN TRY ... END CATCH` and `CREATE TRIGGER ... AS BEGIN` statements with 31-52% fewer allocations and 9-17% less time per statement on the real-world corpus. The statement scanners now upper-case each word at most once per parse instead of on every scan. A block's source text is rendered once into a sized buffer and reused for the text of its statements. Readable output lays a block out from a single rendering of its statements. Parsing SQL Server scripts made of many top-level blocks allocates about 73% less and runs about 20% faster. Parsing the medium SQL Server real-world statements allocates 10% less.

### Behavior changes
- `gosqlx format`, the LSP formatter, and same-dialect transpile print SQL Server conditionals from typed nodes. A branch or loop body keeps the `;` the source gave it, and `SQL()` and compact output stay on one line (`IF @x = 1 SELECT 1 ELSE SELECT 2` is unchanged). Readable output puts each body on its own indented line (`IF @x = 1\n  SELECT 1\nELSE\n  SELECT 2;`), with a `BEGIN ... END` body at the depth of its `IF` or `WHILE`, and statements inside a `BEGIN ... END` body get their `;` as in other typed blocks (`WHILE @x = 1 BEGIN SELECT 1 END` formats compact as `WHILE @x = 1 BEGIN SELECT 1; END`). Rendering preserves the nearest-`IF` binding of `ELSE`. `IfStatement.Unterminated` and `WhileStatement.BodyUnterminated` record the bodies the source left without `;`. Transpiling to another dialect is unchanged: the statement is still refused as procedural code kept as written.
  - LSP document symbols keep their generic `Statement #n` name and variable kind for these statements; their detail stays the statement kind (`IF`, `WHILE`).
- AST and metadata walkers, including `ExtractMetadata`, now visit typed IF/WHILE conditions and bodies, so referenced tables, columns, and functions in those children become visible, as they already are in typed BEGIN and TRY/CATCH blocks.
- The linter now checks IF/WHILE conditions and bodies like other statements. L013 no longer reports a DROP guarded by `IF OBJECT_ID(...) IS NOT NULL` or `IF EXISTS (...)` when the DROP is the branch's direct body or the first statement of its BEGIN/END body. ELSE bodies remain subject to L013. The guard must prove that the dropped object exists: the condition is `OBJECT_ID` with the object's name as a string literal, or `EXISTS` over a system catalog view whose `WHERE` selects it by name or `object_id`. A condition on another object, schema or type, or one that proves nothing (`EXISTS (SELECT 1)`), still reports L013. The rule applies to `DROP SCHEMA`, `SEQUENCE` and `FUNCTION` as well. A schema that only one side states is not compared.
- Validation reports (`gosqlx validate`, the MCP `validate` tool) list the unchecked statements inside a typed IF or WHILE, each at its own position (for example a `PRINT` body), instead of the whole conditional at the `IF`, because the conditional's typed condition and bodies are now checked.
- The security scanner scans a parsed `IF` or `WHILE` as its original source text, as it does `BEGIN ... END` and `TRY ... CATCH`. Code that edits the parsed tree must render it and parse the result again before scanning.
- A parse cancelled inside a SQL Server `IF` or `WHILE` returns the context's error instead of keeping the statement verbatim.
- SQL Server formatting, LSP formatting and same-dialect transpilation now render typed leaves. For example, `set @Count+=1` becomes `SET @Count += 1`. Names, delimiters, data types, Unicode string prefixes and the choice of `EXEC` or `EXECUTE` are preserved. Statements inside blocks and branches retain their terminator marks. Cross-dialect transpilation retains existing successful translations and refusals. Fingerprints are unchanged.
- AST walkers, metadata extraction and lint rules now see the expressions and queries in these statements. For example, the `SET @name` subquery in `08_procs_batches.sql` exposes `dbo.Customers`, `Id` and `Name`. The batch in `11_batches_no_semicolons.sql` exposes `DATEADD`, `GETDATE` and `@@ROWCOUNT`. No linter rule changed findings on the repository SQL fixtures. Outside those fixtures, L016 now flags `SELECT *` in `DECLARE c CURSOR FOR SELECT * FROM t`.
- Validation and MCP analysis no longer report typed leaves as unchecked. For example, `IF @x = 1 PRINT @x` has no opaque body. Verbatim fallbacks retain their prior reporting. Consumers that display concrete AST types see the new types; LSP symbol details keep showing the statement kind.
- The security scanner scans each parsed statement's nonempty `Text` once and skips its children. Hand-built nodes with empty `Text` are traversed normally. Render and reparse edited trees before scanning. Cancellation during typing returns the context error.

### Fixed
- Preserve dots inside quoted parts of DML and DDL targets, such as `INSERT INTO s."a.b"` and `CREATE TABLE s."a.b"`, when formatting, rendering SQL, transpiling and extracting qualified table names.
- `CREATE TABLE t (LIKE s."a.b")`, `MERGE ... UPDATE SET t."a.b" = 1` and `NEXT VALUE FOR s."a.b"` are no longer written with the wrong name (`s.a."b"`); nothing reported it before.
- A pooled tuple, array constructor, array subscript or array slice that the parser drew for a statement that then failed to parse (for example `SELECT (7, 8) +` or `DELETE FROM t LIMIT (1,`) is now returned to its pool instead of being left to the garbage collector. Parse results, errors and allocations are unchanged.
- The tables of a locking clause keep their quotes: `FOR UPDATE OF "a.b"` was formatted to `FOR UPDATE OF a.b`, a different name. `ast.ForClause.TableQuotes` records them, as `ColumnQuotes` does elsewhere. A name whose inner dots cannot be recorded (more than its last eight dots) is refused by the formatter, never rewritten.
- Formatting a statement with a comment between a `U&'...'` Unicode string (or `U&"..."` name) and its `UESCAPE` clause, such as `SELECT U&'x' /* c */ UESCAPE '!'`, no longer panics with an index out of range. The tokenizer reads the literal, the comment and `UESCAPE '!'` as one token, so the comment sits inside a source token; the formatter now keeps it, placing it after the rewritten literal, and the output reparses.
- Formatting an Oracle query whose FROM or JOIN is a table function with a database link, such as `FROM pkg.f@remote_db(1)` or `FROM A@A()`, no longer drops the `@link`: the output called a local function, which changes the query's meaning. The link was already parsed into `TableReference.Modifiers.DBLink`, as for `FROM t@remote`; `AST.SQL()` and the formatter now write it between the function name and its arguments. No AST change; a function with a link in the select list is still rejected by the parser, as before.
- The formatter and `AST.SQL()` no longer drop the delimiters of quoted routine names in two places. `CALL "Pkg"."Proc"(1)` (Oracle, PostgreSQL, Snowflake) and ``CALL `my proc`(1)`` (MySQL) were written without them, which changed the name's case or made the statement invalid; `CallStatement` now records them in a new `NameQuote` field (the last field; zero value: quote only where the content requires it, so keyed literals are unaffected). A delimited function name whose text contains a dot, such as `"a.b"(1)` or a BigQuery ``FROM `p.d.f`(1)``, was split into `a."b"(1)`, the function `b` of schema `a`; it is now written back as one token, and a quoted dotted part next to other parts (`"Pkg"."a.b"(1)`), which a name cannot record, is refused instead of being rewritten. Output for unquoted names is unchanged, and an Oracle `@dblink` on a table function keeps working with quoted names (`FROM "Pkg"."f"@remote_db(1)`).
- A quoted name part that contains a dot keeps its quotes next to other parts. `SELECT "a.b".c` was formatted to `a.b.c`, a different column, and `"Pkg"."a.b"(1)`, `FROM s."a.b"` and BigQuery ``FROM `my-proj.ds`.tbl`` were refused by the formatter; `AST.SQL()` wrote all of them wrong. Column references, function calls and FROM / JOIN / MERGE tables now record such dots (`ast.NameDots`), up to the last eight of a name, and a single quoted token may also have that many. Other names (the target of an INSERT, UPDATE or DELETE, DDL objects, CALL) are still refused, never rewritten. The nodes keep their size, and `parse -f json` output does not show the new field.
- Oracle function calls over a database link parse in expressions: `SELECT pkg.f@remote_db(1) FROM dual`. The link is in `FunctionExtras.DBLink`; transpiling such a call to another dialect fails with an error. A link after the arguments, `f(1)@remote_db`, stays a syntax error, as it is in Oracle.
- Lint rule L013 names bracketed objects in full: `DROP SEQUENCE [dbo].[s] is missing IF EXISTS`, not `DROP SEQUENCE [ is missing IF EXISTS`.
- The GitHub Actions examples in the CLI documentation use `github/codeql-action/upload-sarif@v4`; v2 no longer works.
- Formatting a SQL Server name with an omitted schema next to a delimited part, `FROM db..[my t]`, keeps the two dots. It wrote `db.[].[my t]`, which SQL Server rejects.
- A parsed statement no longer depends on pool reuse: statements taken from the AST pools used to carry empty, non-nil slices (`Returning`, `Output`, `From`, `Using`, `Joins`, `GroupBy`, `Windows`, `Settings`, `DistinctOnColumns`) where a fresh one had nil, so the same SQL could serialize as `[]` or `null` from one call to the next.
- SQLite: formatting or transpiling an `UPDATE` or `DELETE` whose target has an alias writes `AS` (`UPDATE t AS a SET ...`). It was dropped, and SQLite rejects the statement without it.
- Transpiling a script to its own dialect no longer refuses engine-specific forms that dialect has, such as a SQL Server method call on a value (`SELECT @g.STDistance(@h) SELECT 1`). It failed only when the script had to be rendered, for example to add missing semicolons.
- SQL Server: a `BEGIN ... END` block nested in another and left open at the end of input (for example `BEGIN 0 BEGIN !BEGIN`) no longer panics with an index out of range; the script parses as before typed blocks, keeping the block verbatim.

### Security
- Raise the minimum Go version from 1.27.0 to 1.27.5 (`go 1.27.5` in `go.mod`) for the module, the GORM and OpenTelemetry integrations and both tutorials. Go 1.27.0 through 1.27.4 carry standard-library vulnerabilities fixed in 1.27.5 (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049 and CVE-2026-97050). Release binaries and the container image were already built with Go 1.27.5. With the default `GOTOOLCHAIN=auto`, older Go 1.27 toolchains download 1.27.5 automatically.

## [1.19.0] - 2026-12-17 — Go 1.27, typed T-SQL blocks and raw statements

GoSQLX now requires Go 1.27 or later, and release binaries, the MCP image,
Python wheels and the WASM playground are built with Go 1.27.5.
SQL Server `BEGIN ... END` and TRY/CATCH blocks now parse to typed AST nodes,
with unchanged top-level statement boundaries and security findings, and so do
Snowflake `COPY INTO` and `CREATE TASK`, `CREATE TRIGGER`, Oracle materialized
view logs and `ALTER ... COMPILE`. `gosqlx lint` exits the same way for files,
inline SQL and stdin, and every lint surface reports one pass/fail verdict.
`transpile` refuses more constructs that the target engine rejects, and
fingerprints can opt in to folding bind parameters (v3).
The playground defaults to compact AST JSON v1. New grammar, validation and
transpilation coverage increases its size; measured sizes are listed below.

### Breaking Changes
- GoSQLX now requires Go 1.27 or later (`go 1.27.0` in `go.mod`, previously 1.26.1), as do the GORM and OpenTelemetry integration modules. Go 1.26 users can stay on v1.18.x. Prebuilt macOS binaries need macOS 13 (Ventura) or later, the Go 1.27 platform minimum.
- WASM `gosqlxParse` now returns AST JSON v1 when no version argument is given, and rejects version 0. The legacy indented output, announced as transitional in v1.18.0, is removed. Callers that read the legacy shape must request nothing (or `1`) and read v1: compact, with a `node_type` on each node and zero-valued fields omitted. Other WASM responses (`format`, `transpile`, `lint`, `validate`, `analyze`) are compact JSON instead of indented; their fields are unchanged.
- SQL Server `BEGIN ... END` and `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` now parse to `ast.BlockStatement` and `ast.TryCatchStatement`, with the statements inside them parsed as ordinary statements, instead of a verbatim `*ast.UtilityStatement` with `Kind` `"BEGIN"` (#861). Top-level statement boundaries are unchanged, and other dialects and `BEGIN TRAN[SACTION]` are unaffected.
  - Migration: code that type-switches on `*ast.UtilityStatement` for these blocks should handle the new types, or match on `ast.StatementKind`, which returns `BEGIN` for a block and `BEGIN TRY` for a typed TRY/CATCH. A TRY/CATCH that falls back to the verbatim form still reports `BEGIN`, as before. `(*ast.AST).HasOpaqueTSQL` reports whether part of a block could not be typed. The new nodes keep the block's source text in `Text`, and the security scanner scans that text as before, so its findings are unchanged.
  - A statement inside a block that cannot be parsed is kept as a `UtilityStatement` leaf, and a block that cannot be completed falls back to the verbatim form.
  - Blocks nested past the parser's depth limit (100), or holding a statement that reaches it, still parse as before: the blocks within the limit are typed and the innermost block that reaches it is kept verbatim, which `HasOpaqueTSQL` reports. Nothing that parsed before is rejected.
- Snowflake `COPY INTO` and `CREATE TASK`, `CREATE TRIGGER` (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite), Oracle `CREATE MATERIALIZED VIEW LOG` and `ALTER ... COMPILE` now parse to `ast.CopyIntoStatement`, `ast.CreateTaskStatement`, `ast.CreateTriggerStatement`, `ast.MaterializedViewLogStatement` and `ast.AlterCompileStatement` instead of a verbatim `*ast.UtilityStatement` (#1047). Acceptance and statement boundaries are unchanged against v1.18.2 and main, and a statement outside the typed grammar is still a `UtilityStatement`.
  - Migration: code that type-switches on `*ast.UtilityStatement` no longer matches these statements. Handle the new types, or match on `ast.StatementKind`, which returns the same kinds as before (`COPY`, `CREATE TASK`, `CREATE TRIGGER`, `CREATE MATERIALIZED VIEW LOG`, `ALTER PACKAGE`, ...) whichever form it gets. The source text that `UtilityStatement.Text` held is in the new nodes' `Text`; `SQL()` renders their fields.
  - Migration: `gosqlx parse -f json` and other JSON output of the AST name the new types (`"type": "CopyIntoStatement"`, `"CreateTriggerStatement"`, ...) instead of `"UtilityStatement"`, with the new nodes' fields; consumers that key on `"UtilityStatement"` for these statements should key on the new type names or on the statement kind.

### Added
- Add T-SQL procedural AST types (`StmtSpan`, `BlockStatement`, `TryCatchStatement`, `IfStatement`, `IfBranch`, `WhileStatement`, `DeclareStatement`, `VariableDecl`, `CursorDecl`, `SetVariableStatement`, `PrintStatement`, `ReturnStatement`, `ThrowStatement`, `RaiserrorStatement`, `WaitForStatement`, `ExecStatement`, `ExecArg`, `CursorOpStatement`, `BreakStatement`, `ContinueStatement`, `GotoStatement`, `LabelStatement`, `CreateRoutineStatement`, and `RoutineParam`), `StatementKind`, `AST.HasOpaqueTSQL`, and `InsertDialectFields.Exec`, with traversal, SQL rendering, and pool release support.
- Parse common BigQuery Standard SQL expressions when the dialect is `bigquery` (`--dialect bigquery`, `parser.WithDialect`, `gosqlx.ParseWithDialect`). Each of these was rejected before:
  - array literals `[1, 2, 3]`, `ARRAY<STRING>['a']`, and subscripts `arr[OFFSET(0)]`, `arr[ORDINAL(1)]` (`SAFE_OFFSET` and `SAFE_ORDINAL` already parsed), including after a call, `APPROX_QUANTILES(x, 100)[OFFSET(95)]`, and with a field access or a further subscript after it, `a[OFFSET(0)].f` and `a.b[OFFSET(0)].c[SAFE_OFFSET(1)]`
  - `STRUCT(1 AS a, 'x' AS b)` and `STRUCT<a INT64, b STRING>(1, 'x')`
  - `UNNEST([1, 2, 3])` in FROM, `UNNEST(arr) AS x WITH OFFSET AS pos`, and `x IN UNNEST(@ids)` / `x NOT IN UNNEST(...)`
  - `SAFE_CAST(x AS INT64)` and the `ARRAY<..>` and `STRUCT<..>` types in `CAST`/`SAFE_CAST`
  - the `?` positional parameter, `#` line comments, and the typed literals `DATETIME '..'`, `NUMERIC '..'`, `BIGNUMERIC '..'`, `DECIMAL '..'`, `JSON '..'`
  - raw (`r'a\d'`), bytes (`b'abc'`) and raw-bytes (`rb'a\d'`) strings, and triple-quoted strings (`"""..."""`, `'''...'''`) with escapes decoded
- New AST fields carry the new forms: `ast.CastExpression.Safe`, `ast.ArrayConstructorExpression.TypeArgs`, `ast.FunctionExtras.TypeArgs` and `BareName`, `ast.TableModifiers.WithOffset` (`ast.WithOffsetClause`), and the literal prefixes `r`, `b` and `rb` in `ast.LiteralExtras.Prefix`. The rendering of every other dialect is unchanged.
- Transpiling a BigQuery `b'..'` or `rb'..'` literal to another dialect fails with an error, because no other dialect has an equivalent type. Raw strings transpile to an ordinary string with the same text.
- BigQuery rejects `UNNEST()` with no argument, `STRUCT<>(..)`, and an `ARRAY<..>` type with more than one element or a field name; they are syntax errors here too.
- Not covered yet: the scripting statements.
- Parse and format the constraint clauses engines accept after column and table constraints, instead of rejecting them. Every clause is kept in the AST (`ast.ConstraintTail`, `ast.ExcludeConstraint`, `ast.DefaultForConstraint`, `ReferenceDefinition.Match`) and written back by `format`, `SQL()` and the formatter:
  - PostgreSQL: `CHECK (b >= 0) NOT VALID`, `CHECK (...) NO INHERIT`, `FOREIGN KEY ... NOT VALID`, `UNIQUE (a) INCLUDE (b) WITH (fillfactor = 70)`, `ALTER TABLE t ADD CONSTRAINT u UNIQUE USING INDEX i` (also `PRIMARY KEY USING INDEX`), and `EXCLUDE USING gist (a WITH =, b WITH &&) [INCLUDE (...)] [WHERE (...)]`, in `CREATE TABLE` and `ALTER TABLE ... ADD CONSTRAINT`.
  - Standard SQL, PostgreSQL, MySQL, MariaDB, SQLite and Snowflake: `MATCH FULL | PARTIAL | SIMPLE` on `REFERENCES` and `FOREIGN KEY` (rendered before `ON DELETE` / `ON UPDATE`; Oracle, SQL Server, Redshift, BigQuery and ClickHouse reject it), and `[NOT] DEFERRABLE` / `INITIALLY DEFERRED | IMMEDIATE` with the `generic` dialect.
  - MySQL and MariaDB: index options after `KEY`, `INDEX`, `UNIQUE`, `PRIMARY KEY`, `FULLTEXT` and `SPATIAL` (`COMMENT 'x'`, `VISIBLE`, `INVISIBLE`, `WITH PARSER ngram`, `KEY_BLOCK_SIZE = 8`), MySQL `CHECK (...) [NOT] ENFORCED`, MariaDB `PRIMARY KEY (a, p WITHOUT OVERLAPS)` and the `COMPRESSED[=zlib]` column attribute.
  - SQL Server: `ALTER TABLE t ADD CONSTRAINT df DEFAULT 'US' FOR c` (also unnamed), `PRIMARY KEY CLUSTERED (a) WITH (FILLFACTOR = 80) ON [PRIMARY]`, `SPARSE`, and `GENERATED ALWAYS AS ROW START | END HIDDEN` (also through `ALTER TABLE ... ADD`).
  - SQLite: `UNIQUE ON CONFLICT IGNORE`, `NOT NULL ON CONFLICT FAIL`, `PRIMARY KEY ASC | DESC [ON CONFLICT ...] [AUTOINCREMENT]` and table-level `PRIMARY KEY (a, b) ON CONFLICT ROLLBACK`.
  - Oracle: `ENABLE | DISABLE [VALIDATE | NOVALIDATE]` (also `RELY`), `USING INDEX [name | TABLESPACE ts | (...)]`, `INVISIBLE` and `DEFAULT ON NULL expr` columns.
  - Only the constraint kinds and dialects that take a clause accept it: `ON CONFLICT` after `CHECK` in SQLite, `NOT VALID` on a column, `ENABLE` in PostgreSQL, or MySQL index options (`COMMENT`, `VISIBLE`, ...) after `CHECK` or `FOREIGN KEY` still fail to parse. A clause written twice (`MATCH FULL MATCH SIMPLE`, `NOT VALID NOT VALID`, `NO INHERIT NO INHERIT`, two `COMMENT`s, `VISIBLE INVISIBLE`, differing `USING` methods) is a parse error instead of being collapsed. `EXCLUDE ... WITH OPERATOR(schema.op)` parses, and an operator spelled as separate tokens (`WITH = = =`) is rejected.
  - Two inputs that parsed before are now rejected, because no engine accepts them: a dangling `ON` after a column `REFERENCES` (`CREATE TABLE a (x INT REFERENCES p ON)`), and SQL Server `ALTER TABLE t ADD DEFAULT 1` without `FOR column`. Every other output is unchanged.
  - `PRIMARY KEY (a) USING BTREE` (MySQL, MariaDB) now renders its index method, as `PRIMARY KEY USING BTREE (a)`; it was dropped before. A quoted access method (`EXCLUDE USING "g i"`) or parser name still fails closed in `format`.
  - Performance: DDL parse time is unchanged; the larger constraint nodes add about 5% bytes per operation on a 10-constraint `CREATE TABLE` (12.8 KB to 13.5 KB, allocation count unchanged).
- The DDL and utility forms added in this release are accepted only under the dialects whose engine accepts them (and with no dialect or `generic`), so `validate --dialect X`, `ParseWithDialect` and the target re-parse of `transpile` reject them for every other dialect. Before this change each one parsed under all 11 dialects, and `gosqlx transpile` printed SQL the target engine rejects, for example `transpile --from redshift --to postgres "CREATE TABLE t (a INT) DISTSTYLE EVEN"`; it now exits 1 with an error naming the clause.
  - Oracle only: `CACHE`, `COMPRESS FOR ...`, `COMPRESS BASIC`, `ROW | COLUMN STORE COMPRESS`, `STORAGE (...)`, `ORGANIZATION EXTERNAL`, `REJECT LIMIT`, `LOB (...) STORE AS`, `READ ONLY | WRITE`, `ON COMMIT DROP | PRESERVE DEFINITION`, `CREATE PRIVATE TEMPORARY TABLE`, `CREATE [NON]EDITIONABLE | EDITIONING VIEW`, `WITH READ ONLY | CHECK OPTION CONSTRAINT name`, materialized-view `REFRESH ... START WITH ... NEXT ...`, and index `LOCAL (PARTITION ...)` / `GLOBAL PARTITION BY ...`.
  - Redshift only: `DISTSTYLE`, `DISTKEY`, `[COMPOUND | INTERLEAVED] SORTKEY`, `SORTKEY AUTO`, `BACKUP`, `ENCODE AUTO`, `WITH NO SCHEMA BINDING`. MariaDB only: `PAGE_COMPRESSED`, `PAGE_COMPRESSION_LEVEL`, index `IGNORED | NOT IGNORED`. SQL Server only: `[NON]CLUSTERED COLUMNSTORE INDEX`, view `WITH SCHEMABINDING | ENCRYPTION | VIEW_METADATA`, and a `WITH (...)` option whose value has its own list (`SYSTEM_VERSIONING = ON (HISTORY_TABLE = h)`). Snowflake only: view and materialized-view `COMMENT =`, `COPY GRANTS`, `CHANGE_TRACKING =`, materialized-view `CLUSTER BY`, `CREATE | DROP STORAGE | NOTIFICATION | API INTEGRATION`. PostgreSQL only: `TRUNCATE [TABLE] ONLY`, `ALTER COLUMN ... TYPE t COLLATE c`, and `INCLUDE (...)` / `NO INHERIT` after `ALTER TABLE ... ADD CONSTRAINT`.
  - Several dialects: `TRUNCATE [TABLE] IF EXISTS` (ClickHouse, Snowflake); `SUBPARTITION BY` and `(SUBPARTITION ...)` lists (MySQL, MariaDB, Oracle); `MATCH FULL | PARTIAL | SIMPLE` (PostgreSQL, MySQL, MariaDB, SQLite, Snowflake); `CREATE VIEW v AS VALUES (...)` (PostgreSQL, MariaDB, SQLite); `CREATE TABLE c (a, b) AS query` (PostgreSQL, Oracle, Snowflake, Redshift, and SQLite for parity only: v1.18 accepted it under SQLite although SQLite 3.54 rejects it); `EXPLAIN FOR CONNECTION n` (MySQL, MariaDB).
  - The dialect lists come from the live PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, Oracle 23ai, ClickHouse and SQLite engines and from the Snowflake, Redshift and BigQuery documentation. Nothing that v1.18 accepted under a dialect is rejected. Where v1.18 already accepted a form under the target dialect, `transpile` refuses it through its own tables instead (see the `transpile-parity-forms` entries), for example Oracle `ALTER TABLE t SET UNUSED COLUMN c` to PostgreSQL or SQL Server, `CREATE SEQUENCE s NO MINVALUE` to Oracle (ORA-03049) and the column-list `CREATE TABLE c (a, b) AS query` to SQLite.
- `CREATE TABLE` and `CREATE INDEX` accept more trailing clauses, and `format` keeps every one of them.
  - SQL Server: `ON [PRIMARY]`, `ON ps(col)`, `TEXTIMAGE_ON`, `FILESTREAM_ON` after the column list or the index definition (the form SSMS "Script Table as" writes); `WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.h))` and `PERIOD FOR SYSTEM_TIME (a, b)`; graph tables `CREATE TABLE g (id int) AS NODE` and `AS EDGE`; `CREATE CLUSTERED COLUMNSTORE INDEX cci ON t` (the column list is optional) and `CREATE NONCLUSTERED COLUMNSTORE INDEX ix ON t (a, b)`.
  - Oracle: `STORAGE (...)`, `COMPRESS FOR OLTP | QUERY HIGH | ...`, `ROW STORE COMPRESS ADVANCED`, `ORGANIZATION EXTERNAL (...)` with `REJECT LIMIT`, `LOB (c) STORE AS SECUREFILE name (...)`, `CACHE`, `READ ONLY`, `CREATE PRIVATE TEMPORARY TABLE ... ON COMMIT DROP DEFINITION`, `SUBPARTITION BY HASH | LIST | RANGE | KEY (...) [SUBPARTITIONS n]` with per-partition `(SUBPARTITION s ...)` lists (MySQL too), and index partitioning `LOCAL (PARTITION p, ...)` / `GLOBAL PARTITION BY RANGE (...) (...)`.
  - MariaDB: `CREATE INDEX i ON t (c) IGNORED | NOT IGNORED`, `PAGE_COMPRESSED=1`, `PAGE_COMPRESSION_LEVEL=n`.
  - Redshift: `DISTSTYLE`, `DISTKEY (c)`, `[COMPOUND | INTERLEAVED] SORTKEY (...)`, `SORTKEY AUTO`, `BACKUP YES | NO`.
  - `CREATE TABLE c (id, v) AS SELECT 1, 2` (a column-name list before `AS query`: PostgreSQL, Oracle, Snowflake and Redshift; also accepted under SQLite, for parity with v1.18, although SQLite rejects it) and PostgreSQL `CREATE TABLE t2 AS TABLE t1 [WITH [NO] DATA]`.
  - The clauses that take free-form text (`STORAGE`, `ORGANIZATION EXTERNAL`, `LOB`, `ON <filegroup>`, `DISTKEY`, ...) are stored as `ast.TableOption` with form `TableOptionText`; `ast.RawClauseIsSafe` decides whether a hand-built value is written (it must be closed, balanced and free of `;` and comments). `ast.PartitionBy.Sub`, `ast.PartitionDefinition.SubPartitions`, `CreateTableExtras.GraphKind` / `AsColumns` / `AsTableKeyword` and `CreateIndexExtras.Partitioning` / `PartitionDefs` hold the new structure.
  - Column and constraint level Oracle and Redshift syntax (`INVISIBLE`, `DEFAULT ON NULL`, inline `USING INDEX`, `ENABLE VALIDATE`, `IS JSON`, `ENCODE`) is not part of this change.
  - Table and index option text that cannot be written back (it contains `;`, `#` or a backslash outside a literal), a repeated `ON <filegroup>` or `COMPRESS FOR` / `ROW STORE COMPRESS` clause, a repeated clause word (`ADVANCED ADVANCED`) and a string literal used as a filegroup are parse errors rather than being accepted and then dropped by `format`. Comments written inside such a clause are moved in front of the statement, as for other statement-internal comments; a MySQL `'a\'b'` literal inside a clause is written as `'a''b'` (same value).
  - Not covered: Oracle `SUBPARTITION TEMPLATE`, `STORE IN`, `PARTITIONS n` after `SUBPARTITION BY HASH`, MySQL subpartition options, `ALTER TABLE .. REORGANIZE PARTITION` with subpartitions.
- Parse more CREATE VIEW, CREATE SEQUENCE and ALTER forms, and keep every word when formatting.
  - Views: SQL Server `CREATE VIEW v WITH SCHEMABINDING, ENCRYPTION, VIEW_METADATA AS ...` (also `CREATE OR ALTER VIEW`), Snowflake `COMMENT = '...'` / `COPY GRANTS` / `CHANGE_TRACKING = ...` (also on materialized views, with `CLUSTER BY (...)`), Oracle `CREATE [OR REPLACE] [NON]EDITIONABLE | EDITIONING VIEW`, `WITH READ ONLY | CHECK OPTION CONSTRAINT name`, Redshift `WITH NO SCHEMA BINDING`, and `CREATE VIEW v AS VALUES (1, 2)` (PostgreSQL, MariaDB, SQLite).
  - Oracle materialized views: `REFRESH FAST START WITH SYSDATE NEXT SYSDATE + 1` (the schedule expressions are on the AST as `RefreshStart` / `RefreshNext`) and `CREATE MATERIALIZED VIEW LOG ON t WITH PRIMARY KEY INCLUDING NEW VALUES` (kept as written).
  - MariaDB sequences: signed numbers (`START WITH -1 INCREMENT BY -1 MINVALUE -100`), qualified names (`db.s`), `CREATE TEMPORARY SEQUENCE`, the `START = 5` / `INCREMENT = 2` / `CACHE = 5` forms, `NOMINVALUE` / `NOMAXVALUE` / `NO MINVALUE` (new `SequenceOptions.NoMinValue` / `NoMaxValue`), table options (`ENGINE = InnoDB`, `COMMENT = '...'`) and `DROP SEQUENCE a, b` (new `DropSequenceStatement.MoreNames`). Sequence statements now keep the quoting of their names when formatted.
  - ALTER: `ALTER SYSTEM SET | RESET` (PostgreSQL), `ALTER PACKAGE name COMPILE [BODY]`, Oracle `ALTER TABLE t SET UNUSED COLUMN c`, `DROP UNUSED COLUMNS` and `MERGE PARTITIONS p1, p2 INTO PARTITION p3`, MariaDB `ALTER TABLE t WAIT 5 | NOWAIT ADD COLUMN ...` (`AlterStatement.Wait`), Snowflake `ALTER TABLE t ALTER (c SET DATA TYPE ...)`, PostgreSQL `ALTER COLUMN c SET DATA TYPE text COLLATE "C"` (`AlterTableOperation.Collate`) and Redshift `ALTER TABLE t APPEND FROM s`.
  - These forms were syntax errors before. Only invalid input is newly rejected: `CREATE MATERIALIZED VIEW m REFRESH START WITH AS SELECT 1` and `... REFRESH START WITH SYSDATE NEXT AS SELECT 1` (a schedule keyword with no expression) were accepted with the words kept and are now syntax errors under the Oracle dialect (and with no dialect), because the expression is parsed; Oracle rejects both. Other dialects keep the v1.18 reading. `CREATE MATERIALIZED VIEW LOG ON t` is accepted only for the Oracle dialect (and with no dialect) and needs a table name after `ON`; it is kept as written, so the words after the table name are not checked. A failing `CREATE VIEW v AS VALUES ...` now reports its own line and column. Two outputs change: under the Oracle dialect (and with no dialect) a materialized view that already parsed with `START WITH x` / `NEXT y` words now writes them after its other REFRESH words (`REFRESH ON DEMAND START WITH x NEXT y`, the same clause in another order), and sequence names with delimiters are written with the dialect's delimiters instead of always double-quoted. Scripts parsed with a dialect other than the one they are written for can also succeed where they failed (for example `ALTER SYSTEM ...` under `--dialect postgresql`).
- Parse INSERT, MERGE, UPDATE, DELETE and TRUNCATE forms that were rejected, and render them in `SQL()` and the formatter:
  - SQL Server `INSERT INTO r EXEC dbo.p @a = 1` (also `EXECUTE`, `@rc = proc`, a module variable, `EXEC ('...')`, `OUTPUT` and `DEFAULT` arguments). The source is stored in `InsertDialectFields.Exec` as an `ExecStatement`; the formatter keeps `EXEC dbo.p @a = 1` on its own line after the column list.
  - SQL Server `MERGE t WITH (HOLDLOCK) AS x USING ...`: the target hints are stored in `MergeStatement.TargetTable.TableHints`.
  - `MERGE ... WHEN MATCHED THEN UPDATE SET (a, b) = (s.a, s.b)`: a tuple target, stored in `SetClause.Tuple`, a `*SetTuple` holding the column names and their delimiters (with `Column` empty). PostgreSQL and generic only; Oracle and SQL Server reject it.
  - MySQL `INSERT INTO t VALUES ROW(1, 2), ROW(3, 4)` (`InsertDialectFields.ValuesRow`) and `x = ANY (VALUES ROW(1), ROW(2))`; `x = ANY (VALUES (1), (2))` also parses in PostgreSQL, MariaDB, ClickHouse and generic (SQL Server, Oracle, SQLite, Snowflake, BigQuery and Redshift reject it, as their engines do; Oracle 23ai fails with ORA-63813, and v1.18 rejected it under Oracle too).
  - MySQL and MariaDB `INSERT INTO t PARTITION (p0, p1) ...` (`InsertDialectFields.Partitions`).
  - MariaDB `UPDATE t FOR PORTION OF p FROM x TO y SET ...` and `DELETE FROM t FOR PORTION OF p FROM x TO y` (`DMLTargetFields.PortionOf`).
  - ClickHouse `TRUNCATE TABLE IF EXISTS logs` (also without `TABLE`), `INSERT INTO TABLE events (a) VALUES (1)` and `INSERT INTO t FORMAT JSONEachRow {...}` with the data kept as written (`InsertDialectFields.InlineData`). Tokens carry no tab characters, so inline data after the tab-separated formats (`TSV`, `TabSeparated*`, `TSKV`, `CustomSeparated*`, `Template*`) is refused with an unsupported-feature error instead of being written back altered; line breaks and runs of spaces are kept. A comment inside the inline data makes `format` fail with `ErrUnplaceableComment` instead of moving the comment out of the data.
  - PostgreSQL `TRUNCATE ONLY t, u` (`TruncateStatement.Only`, per table) and `TRUNCATE TABLE IF EXISTS` (`TruncateStatement.IfExists`).
  - Oracle `INSERT INTO t x (a) VALUES (1)` (a target alias without `AS`, `InsertDialectFields.TableAliasBare`; not after a target spelled `TABLE`, so `INSERT INTO TABLE events (a)` stays an error in Oracle, as ORA-00903) and Snowflake `INSERT ALL | FIRST INTO ... SELECT` multi-table inserts.
- Parse and render primary-expression, postfix-access and function-clause forms that the engines accept.
  - Typed literals with a time zone: `TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'`, `TIME WITHOUT TIME ZONE '10:00:00'`, `timestamp(3) with time zone '...'` (PostgreSQL and the generic dialect; Oracle, which rejects it with ORA-00923, and the other dialects keep rejecting it). Previously `WITH` was routed to the CTE parser and reported a misleading CTE error.
  - Aggregate `ALL` qualifier: `COUNT(ALL x)` (`ast.FunctionExtras.All`; generic, PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite and ClickHouse; Snowflake, BigQuery and Redshift keep rejecting it); `SUBSTRING(x SIMILAR p ESCAPE e)` (PostgreSQL and generic).
  - `INTERVAL <expression> <unit>` takes arithmetic values: `INTERVAL 1 + 1 HOUR`, `NOW() + INTERVAL n * 2 DAY` (MySQL, MariaDB and ClickHouse only; PostgreSQL and the other dialects still reject it). The operand is parsed once, so nested INTERVALs stay linear.
  - Member access on a call result without parentheses: ClickHouse `tuple(1, 2).1` and chains such as `tuple(1, (2, 3)).2.1`, Oracle `value(p).name` and `XMLAGG(...).getclobval()`, SQL Server `@x.value('(/a)[1]', 'int')` and `CAST(x AS xml).value(...)` (`ast.FieldAccessExpression.Bare`).
  - SQL Server static member calls `geography::Point(1, 2, 4326).STDistance(g)` (new `ast.StaticMemberExpression`; they used to be rewritten as `CAST(geography AS Point(1,2,4326))`), `$PARTITION.pf(x)`, and `TOP (SELECT ...)`.
  - ClickHouse map literals `{'k': 'v'}` in the rows of `INSERT ... VALUES`, the only place the engine accepts them (in a query ClickHouse needs `map('k', 'v')`, so `SELECT {'k': 'v'}` stays an error; the Snowflake object constant is unchanged) and MySQL/MariaDB ODBC escapes `{d '...'}`, `{t '...'}`, `{ts '...'}`, `{fn NOW()}` (new `ast.ODBCEscape`).
  - SQL/JSON function clauses, stored as `ast.KeywordArgument` values in `FunctionExtras.Tail` and written back in source order: `JSON_VALUE(doc, '$.a' RETURNING SIGNED DEFAULT 'x' ON EMPTY NULL ON ERROR)`, `JSON_QUERY(doc, '$.a' RETURNING VARCHAR2(100) WITH CONDITIONAL ARRAY WRAPPER)`, `JSON_ARRAYAGG(x ORDER BY y RETURNING CLOB)`, `JSON_OBJECTAGG(k VALUE v RETURNING CLOB)`, `JSON_SERIALIZE(doc RETURNING CLOB PRETTY)` and `JSON_TRANSFORM(doc, SET '$.a' = 1, REMOVE '$.b')` (operations are comma-separated `KeywordArgument` values with `Comma` set). The clauses are read in PostgreSQL, Oracle and the generic dialect (`JSON_TRANSFORM` in Oracle and generic only); MySQL reads only `JSON_VALUE ... RETURNING <cast type>` (`SIGNED`, `UNSIGNED`, `CHAR(n)`, `DECIMAL`, `DATE`, `DATETIME`, `TIME`, `JSON`, ...) and its `ON EMPTY` / `ON ERROR` handlers, so `RETURNING INT` is an error there as in MySQL 8.4. MariaDB, SQL Server, SQLite, ClickHouse, Snowflake, BigQuery and Redshift reject the clauses, as their engines do.
  - `expr IS [NOT] JSON [VALUE|ARRAY|OBJECT|SCALAR] [STRICT|LAX] [WITH|WITHOUT UNIQUE KEYS]` (Oracle, PostgreSQL; new `ast.JSONPredicate`).
  - Oracle `expr AT LOCAL` (`AtTimeZoneExpression.Local`) and `TREAT(x AS [REF] type)` (`TREAT(x AS type)` also in PostgreSQL and generic; `AS REF` in Oracle and generic).
  - MariaDB dynamic-column values with types `COLUMN_CREATE('a', 1, 'b', 'x' AS CHAR)`, `COLUMN_ADD(d, 'a', 1 AS INTEGER)` (MariaDB only) and `PREVIOUS VALUE FOR seq` (`NextValueForExpression.Previous`).
  - Transpile fails closed for these forms. `transpile` reports "has no equivalent in <target>" instead of copying them into a target that rejects or misreads them: time-zone typed literals (only PostgreSQL has them), `INTERVAL <expr> <unit>` (MySQL, MariaDB, ClickHouse), member access on a call result, `AT LOCAL` and `TREAT` (Oracle), SQL/JSON clauses, `IS JSON` (Oracle, PostgreSQL), `PREVIOUS VALUE FOR` (MariaDB), SQL Server static member calls and `SUBSTRING .. SIMILAR` (PostgreSQL). Snowflake object constants still fail for ClickHouse: a Snowflake OBJECT may mix value types, a ClickHouse Map may not.
  - Legacy fingerprints (`ModeLegacy`) of SQL Server `geography::Point(1,2,3)` keep the v1.17 `CAST(geography AS Point(1,2,3))` normal form, so stored fingerprints do not change (`ast.StaticMemberExpression.AsCast`); `format` now keeps `geography::Point(1, 2, 3)`.
- `gosqlx.Normalize` and `gosqlx.Fingerprint` accept `WithDialect`, which tokenizes with the dialect's quoting and escape rules (MySQL backticks, SQL Server brackets, Snowflake backslash escapes). Without the option, output is byte-identical to earlier releases, so stored `v2:` fingerprints are unaffected.
- Parse an implicit column alias after any select item, in every dialect. `SELECT id name FROM users`, `SELECT t.id mail FROM t` and `SELECT count(*) total FROM t` used to fail with "expected FROM, semicolon, or end of statement"; only aliases after functions, literals and a few Oracle pseudo-columns were accepted. A word that ends the item or starts the next statement (FROM, INTO, UNION, LIMIT, and in SQL Server scripts without semicolons UPDATE, EXEC, GO and the like) is still not taken as an alias.
- Accept a string literal as a column alias, with or without `AS`, in MySQL, MariaDB, SQLite and SQL Server (`SELECT id 'ident' FROM t`, `SELECT id AS 'c d' FROM t`). SQL Server previously rejected `AS 'c d'`. One effect: in SQLite and SQL Server, `SELECT date '2024-01-01'` (a word before a string, where the dialect has no typed literal) now parses as the column `date` with the alias `2024-01-01`, as those engines read it, instead of failing.
- Accept words that are not reserved as names: in MySQL and MariaDB `ROW`, `END` and `CURRENT` as column, qualified column, table and alias names (`SELECT end, row FROM t`, `INSERT INTO end (a) VALUES (1)`, `CREATE TABLE end (current INT)`); in every dialect `TARGET`, `SOURCE`, `MATCHED` and the other plain-name keywords as table aliases, with or without `AS` (`SELECT 1 FROM t target WHERE target.a = 1`).
- ClickHouse: accept a trailing comma before `FROM` in the select list (`SELECT user_id, FROM events`) and `like(...)` / `ilike(...)` called as functions (`WHERE ilike(url, '%x%')`). Snowflake: accept `FILTER(array, lambda)` as a function call.
- Known limits of the non-reserved words: `SHARE`, `FIRST`, `LAST` and `NEXT` parse as column names but are still not accepted as bare table names. `CASE ... END end` (MySQL, END as the alias of a CASE) is still rejected. `gosqlx format` refuses MySQL and MariaDB queries that use `end`, `row` or `current` as a table name or table alias (for example `SELECT a FROM t AS end`) with a formatter error, because the formatter writes those names with ANSI double quotes, which MySQL reads as strings; it never emits changed SQL. `validate` and `parse` accept them.
- Tokenizer and parser accept more valid SQL per dialect:
  - PostgreSQL: the jsonpath operator `@?` (`data @? '$.a'`), pgvector's `<#>`, the `NOT LIKE` / `NOT ILIKE` operators `!~~` and `!~~*` (they used to lex as `!~` followed by `~`), and the network operators `<<=` and `>>=`. Other dialects read these characters as before, and format refuses them for a target that has no equivalent.
  - Oracle: `^=` (written back as `!=`), `nq'[text]'` national alternative-quote literals (kept as written for Oracle, written as `N'text'` for other targets) and quoted bind names such as `:"My Bind"`.
  - SQL Server: `!<` and `!>`, written back as `>=` and `<=`, their exact equivalents.
  - MySQL and MariaDB: character-set introducers separated from the string by whitespace (`_binary 'abc'`, `_utf8mb4 'x' COLLATE utf8mb4_bin`, `_latin1 'x'`; the name must be a character set, so `_col 'x'` is still not a literal), and quoted or dotted user variables (``@`my var` ``, `@'name'`, `@"name"`, `@a.b`). Format writes the introducer next to the string, `_binary'abc'`, which the engines read the same.
  - The generic dialect reads `N'..'`, `X'..'` and `B'..'` literals, and format keeps the `#` operator it parses instead of refusing it.
  - Redshift accepts `ILIKE`, `SELECT TOP n` and `PIVOT` / `UNPIVOT`, and ClickHouse accepts `QUALIFY`, `SELECT TOP n`, `ILIKE` and the null-safe `<=>`. A column named `top` still parses in these dialects (the clause needs a number after `TOP`). Neither reads `TOP n PERCENT` (a SQL Server modifier; in ClickHouse `TOP 5 PERCENT a` is a column named `PERCENT`), and Redshift does not read `TOP n WITH TIES` either; ClickHouse does, as the engine does.
  - Because `QUALIFY`, `PIVOT` and `UNPIVOT` are clauses there, a bare table alias spelled that way (`FROM t qualify` in ClickHouse, `FROM t pivot` in Redshift) is now an error, as it is in the engines (checked against ClickHouse); `AS qualify` still parses. `format` and `SQL()` write `AS` before an alias with one of these three names (`FROM t pivot` becomes `FROM t AS pivot`), so the output re-parses; the words are not quoted, which would change how a case-folding dialect resolves them. Oracle, which rejects `AS` before a table alias, is the exception: format and transpile with the Oracle dialect write the delimited upper-case spelling (`FROM t "PIVOT"`), the same name there.
- MCP `analyze_sql`, `extract_metadata` and `lint_sql` accept an optional `dialect` argument (for example `sqlserver`), so T-SQL blocks such as `BEGIN TRY ... END CATCH` are analysed with the SQL Server parser. Aliases such as `mssql`, `tsql` and `postgres` are accepted by every dialect-aware tool.
  - `validate_sql` reports an unknown dialect as a tool error (`isError`), like `parse_sql`, instead of `{valid:false}`.
  - `validate_sql` on empty or comment-only input (`-- only a comment`) returns `{valid:true, statement_count:0}` instead of an invalid result at line 0, column 0.
  - A lone `;` (or only semicolons, comments and whitespace) is valid with `statement_count: 0` in `validate_sql`, like every other surface.
  - Dialect names are resolved by the shared `keywords.ResolveDialect`; the error for an unknown dialect now reads `unknown SQL dialect "x"; valid dialects: ... (aliases: ...)`.
  - `format_sql` accepts the same optional `dialect` argument (`sqlserver` formats T-SQL blocks).
  - Empty-equivalent input (comment-only, whitespace-only, lone `;`) is valid with zero statements in every MCP tool: `parse_sql` returns `statement_count: 0`, `extract_metadata` empty lists, `format_sql` returns the input as written. Previously `parse_sql`, `extract_metadata` and `format_sql` failed with a positionless E2005 at line 0, column 0 (and `analyze_sql` reported it under `errors`).
  - The `dialect` schema enum of every tool now lists the accepted aliases (`mssql`, `tsql`, `pg`, `postgres`, ...) next to the canonical names, so clients that enforce the enum can send them.
  - The `dialect` description of every tool in `tools/list` says that names are case-insensitive and lists the accepted aliases; the enum itself lists the lower-case spellings. The `validate_sql` description lists its `statement_count` and `unchecked_statements` result fields.
  - `validate_sql` reports procedural code kept as verbatim text under `unchecked_statements` (see the validate-unchecked entry).
- Parse more valid predicates and operators, each rendered back by `SQL()` and the formatter:
  - `BETWEEN [NOT] SYMMETRIC | ASYMMETRIC` (PostgreSQL and the generic dialect; `BetweenExpression.Symmetry`), for example `a BETWEEN SYMMETRIC 5 AND 1`. In other dialects `symmetric` stays an ordinary name.
  - `UPDATE ... WHERE CURRENT OF cursor` and `DELETE ... WHERE CURRENT OF cursor`, with SQL Server's `GLOBAL` (new `CurrentOfExpression`).
  - MySQL `expr MEMBER OF (json_array)`.
  - `x = ANY (1, 2, 3)`, `> ALL (...)` and `SOME (...)` over an expression list for Oracle and the generic dialect (`AnyAllExpression.List`), and a `VALUES` table constructor as the subquery of `IN`, `ANY`, `SOME` and `ALL`: `x = ANY (VALUES ROW(1), ROW(2))` (MySQL) and `x IN (VALUES (1), (2))`. The latter used to be read as a call to a function named `VALUES` followed by a second list item. The subquery reading follows the engines: `IN (VALUES ...)` in PostgreSQL, MySQL (only `VALUES ROW(...)`), MariaDB, SQLite, ClickHouse and generic (elsewhere, including Oracle, and in MySQL without `ROW`, the old function-call reading stays, so `x IN (VALUES (1), (2))` and `x = SOME (VALUES (1))` still parse there as in v1.18); `ANY`/`ALL`/`SOME (VALUES ...)` without SQLite and Oracle (Oracle 23ai rejects it with ORA-63813, and its `ANY (1, 2)` list form does not take `VALUES (1), (2)` either); `EXISTS (VALUES ...)` in PostgreSQL, MySQL, MariaDB, SQLite and generic.
  - ClickHouse `IN` without parentheses: `a IN [1, 2, 3]`, `a IN tuple(1, 2)`, `c IN {ids:Array(String)}`, `c GLOBAL IN {ids:Array(String)}` and `c IN set_name`. `GLOBAL` is now kept on every such form.
  - `IS [NOT] NAN` and `IS [NOT] INFINITE` (Oracle), and `IS [NOT] JSON [VALUE | ARRAY | OBJECT | SCALAR] [WITH | WITHOUT UNIQUE [KEYS]]` (PostgreSQL 16, Oracle, which also takes `FORMAT JSON`, `STRICT | LAX` and `ALLOW | DISALLOW SCALARS`) as the new `IsPredicateExpression`.
  - The row predicate `(a, b) OVERLAPS (c, d)` (PostgreSQL and the generic dialect).
  - PostgreSQL's schema-qualified operator `a OPERATOR(pg_catalog.+) b`.
- Parse and format valid SELECT tail clauses, CTE forms and FROM items that were rejected before, in the dialects that accept them:
  - Several locking clauses in one query, `SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2` (MySQL, PostgreSQL), and qualified `OF` targets, `FOR UPDATE OF t.col` (Oracle, PostgreSQL, MySQL). MariaDB, Oracle, SQL Server and SQLite keep rejecting a second locking clause, as their engines do. `ast.ForClause.Next` links the clauses in source order.
  - ClickHouse `SELECT 1 INTO OUTFILE 'x.csv' [AND STDOUT] [APPEND | TRUNCATE] [COMPRESSION 'gzip' [LEVEL 3]]`, scalar CTEs with a function call, `WITH toDate('2024-01-01') AS start SELECT start`, `ORDER BY a ASC NULLS LAST COLLATE 'en'`, `JOIN b USING id, name` without parentheses, and `FROM {t:Identifier}`, also qualified, `FROM {db:Identifier}.{t:Identifier}`. A delimited name that merely looks like a parameter, `"{a:b}"`, keeps its delimiters.
  - PostgreSQL `FROM parent *` (descendant marker), `GROUP BY DISTINCT ...` (PostgreSQL and the generic dialect; other dialects keep rejecting it), `GROUP BY ()` (PostgreSQL, SQL Server, Oracle, ClickHouse and generic; MySQL, MariaDB and SQLite reject it, and Snowflake, BigQuery and Redshift keep rejecting it as before), and `JSON_TABLE(ctx, path COLUMNS (... PATH ...))` in `FROM` (PostgreSQL 17).
  - MariaDB `FOR SYSTEM_TIME AS OF NOW() - INTERVAL 1 DAY`, `AS OF TRANSACTION n`, `BETWEEN TRANSACTION a AND b`, `FROM TRANSACTION a TO b`; a parenthesized comma table list `FROM (t1, t2) JOIN t3 ON ...` (MariaDB and MySQL only; the former E4001 error is gone for those two dialects and stays for every other dialect, including PostgreSQL, SQL Server, Oracle, SQLite, Snowflake and ClickHouse); recursive CTE `CYCLE x RESTRICT` (MariaDB only); and `SELECT ... PROCEDURE ANALYSE(...)` (MariaDB only: MySQL 8 removed the clause).
  - A stand-alone `VALUES (1), (2) ORDER BY 1 DESC LIMIT 1` (and `OFFSET` / `FETCH`), kept in the new `ast.Values.Tail` (PostgreSQL, MySQL with `VALUES ROW(...)`, MariaDB, Oracle and generic; SQLite, SQL Server and ClickHouse reject the tail), and the same tail after a set operation of VALUES queries, `VALUES (1) UNION VALUES (2) ORDER BY 1`. A parenthesized VALUES with its own tail as a set-operation operand, `(VALUES (1) ORDER BY 1) UNION ...`, still fails to parse.
  - Snowflake `ORDER BY ALL`, Oracle partitioned outer joins `t1 PARTITION BY (c) RIGHT OUTER JOIN t2 ON ...` (the clause is written after the table alias, as Oracle requires), and SQL Server graph `FROM t FOR PATH [AS p]`.
  - New AST fields: `ForClause.Next`, `SelectInto.{AndStdout,Append,Truncate,Compression,CompressionLevel}`, `OrderByExpression.Collate`, `GroupByModifiers.Distinct`, `ForSystemTimeClause.{Point,Start,End}Transaction`, `CTECycleClause.Restrict`, `TableModifiers.{InheritStar,ForPath,QueryPartition}`, `SelectExtras.Procedure`, and `Values.Tail`. All render back with `SQL()` and the formatter.
- Parse statements the live engines accept that the dialect parsers rejected, so `transpile` no longer refuses them when its target check re-parses the output. Each form is accepted only in the dialects whose engine runs it:
  - ClickHouse: `X'..'` and `B'..'` string literals; `START TRANSACTION` (bare; `READ ONLY` and `WITH CONSISTENT SNAPSHOT` are still rejected, as ClickHouse rejects them); the `DIV` and `MOD` operators (a trailing `a mod` before `FROM` or `,` stays an alias, as before); the `SELECT * ILIKE 'pat'` column matcher; `UNDROP TABLE [db.]t [UUID '...'] [ON CLUSTER c]` (no `IF EXISTS`, no `UNDROP DATABASE`); an empty `IN ()`; `final` as a table or CTE name (`WITH final AS (...) SELECT * FROM final`, `FROM db.final`, `FROM final FINAL`; `FINAL` after a table is still the modifier); and `(expr).field`, read as `tupleElement`.
  - Oracle (23ai): `GROUP BY ALL`, `INSERT INTO t SET a = 1, b = 'x'`, and `(expr).attribute` on a parenthesized object value. `(expr).*` and a field of a subquery or row value are still rejected, as Oracle rejects them. `GROUP BY ALL` takes no `WITH ROLLUP`, `WITH CUBE` or `WITH TOTALS`, and `INSERT .. SET` takes only Oracle's `RETURNING .. INTO` and `LOG ERRORS` after it: `ON DUPLICATE KEY UPDATE`, `ON CONFLICT`, a row alias and `RETURNING` without `INTO` are rejected, as Oracle rejects them.
  - SQL Server: `ALTER TABLE t DROP INDEX ix` (not `DROP INDEX IF EXISTS`, which SQL Server rejects). The index name is a regular or delimited identifier; a T-SQL reserved word such as `KEY` or `COLUMN` is rejected unless delimited (`[key]`), and `DROP INDEX CASCADE` / `DROP INDEX RESTRICT` keep their previous reading as a drop of a column named `INDEX`. A non-reserved word that main read another way, such as `ALTER TABLE t DROP INDEX THROW`, is now read as dropping the index `THROW`, as SQL Server does.
  - MariaDB: the `AS int_type` sequence option (`CREATE SEQUENCE s AS BIGINT UNSIGNED START WITH 1`, `ALTER SEQUENCE s AS INT`), kept in the new `ast.SequenceOptions.DataType` and written back by `SQL()` and `format`. Non-integer types still fail.
  - PostgreSQL and SQLite: `tables` as a column name (`SELECT tables FROM t`).
  - Other dialects accept and reject the same statements as before.
- Transpile: rewrite rules are now keyed by the construct and the target dialect instead of an exact source/target pair, so more translations succeed and produce SQL the target accepts.
  - MariaDB is treated as MySQL family: a MariaDB source gets the MySQL rules (`AUTO_INCREMENT` to `SERIAL`, `TINYINT(1)` to `BOOLEAN`) and a MariaDB target gets the PostgreSQL-to-MySQL rules. Example: `gosqlx transpile --from mariadb --to postgres "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)"` now gives `CREATE TABLE t (id SERIAL PRIMARY KEY)`.
  - `ILIKE` becomes `LOWER(a) LIKE LOWER(b)` (and `NOT ILIKE` `NOT LIKE`) for MySQL, MariaDB, SQL Server, Oracle and SQLite targets from every source dialect, not only PostgreSQL to MySQL. Example: `--from clickhouse --to mysql "SELECT * FROM t WHERE url ILIKE '%p%'"`.
  - `FETCH FIRST n ROWS ONLY` and `OFFSET m ROWS FETCH NEXT n ROWS ONLY` become `LIMIT n` / `LIMIT n OFFSET m` for MySQL, MariaDB and SQLite. `OFFSET` without a limit gets `LIMIT 18446744073709551615` (MySQL, MariaDB) or `LIMIT -1` (SQLite), which those targets require; `FETCH ... PERCENT` and `WITH TIES` return an error. From SQLite, `LIMIT -1` (no limit) is dropped for every other target.
  - `||` concatenation to SQL Server becomes `+` with `CAST(... AS NVARCHAR(MAX))` around every operand that is not a string literal, which keeps `||` semantics for non-string operands and NULL. Example: `first || ' ' || last` gives `CAST(first AS NVARCHAR(MAX)) + ' ' + CAST(last AS NVARCHAR(MAX))`.
  - SQL Server targets: `START TRANSACTION` becomes `BEGIN TRANSACTION` (also for SQLite), typed literals `DATE '2024-01-02'` / `TIMESTAMP '...'` become `CAST('...' AS DATE | DATETIME2)`, `EXTRACT(YEAR FROM d)` becomes `DATEPART(year, d)`, `SUBSTRING(s FROM a FOR n)` becomes `SUBSTRING(s, a, n)`, `CURRENT_DATE` becomes `CAST(GETDATE() AS DATE)`, `d + INTERVAL '1 day'` becomes `DATEADD(day, 1, d)`, and `TRUE` / `FALSE` become `1` / `0` (`1 = 1` / `1 = 0` where the literal is a condition; also for Oracle). EXTRACT fields without an exact `DATEPART`, compound or fractional intervals, `INTERVAL` anywhere else and `IS [NOT] TRUE` return an error.
  - SQLite targets: typed literals become `DATE('...')`, `TIME('...')` and `DATETIME('...')`, because `CAST('2024-01-02' AS DATE)` would give the number 2024 in SQLite.
  - MySQL targets: a bare `VALUES (1, 2)` query (also as a derived table or set operand) becomes `VALUES ROW(1, 2)`, which MySQL 8 requires.
  - Auto-increment columns are rewritten for every source and target: `AUTO_INCREMENT`, SQLite `AUTOINCREMENT` and T-SQL `IDENTITY(1,1)` become `SERIAL` (PostgreSQL), `AUTO_INCREMENT` (MySQL, MariaDB), `INTEGER PRIMARY KEY AUTOINCREMENT` (SQLite), `IDENTITY(1,1)` (SQL Server) or `GENERATED BY DEFAULT AS IDENTITY` (Oracle). `IDENTITY` with another seed or increment, or an auto-increment column SQLite cannot express, returns an error.
  - Common vendor functions with an exact equivalent are rewritten for targets that lack them: `IFF` / `IIF` to `CASE WHEN`, two-argument `ISNULL` / `IFNULL` / `NVL` to `COALESCE`, `ZEROIFNULL(x)` to `COALESCE(x, 0)`, `NULLIFZERO(x)` to `NULLIF(x, 0)`, and `NOW()` to the target's current-timestamp spelling (SQL Server `GETDATE()` follows the fail-closed current-time rule). MySQL `DATE_ADD(d, INTERVAL n unit)` and `DATE_SUB` become `DATEADD` for SQL Server.
  - ClickHouse source: `==` becomes `=`, `count()` becomes `COUNT(*)`, and the column types `Int8`..`Int64`, `UInt8`..`UInt64`, `Float32`, `Float64`, `String`, `DateTime`, `Date`, `UUID`, `Bool` (also inside `Nullable(...)` and `LowCardinality(...)`) map to the target's type. SQL Server source: `NVARCHAR(n)`, `NVARCHAR(MAX)`, `VARCHAR(MAX)`, `NCHAR(n)`, `BIT`, `TINYINT`, `DATETIME2`, `UNIQUEIDENTIFIER` map likewise. The same mapping applies to `CAST` types.
  - MySQL / MariaDB source: integer display widths are dropped for SQL Server, Oracle and Snowflake targets (`INT(11)` to `INT`), and `TINYINT(1)` becomes `BIT` (SQL Server) or `NUMBER(1)` (Oracle); they rejected the widths before.
  - SQLite source: `INSERT OR IGNORE` becomes `INSERT IGNORE` (MySQL, MariaDB) or `ON CONFLICT DO NOTHING` (PostgreSQL); `OR ABORT` is dropped. `INSERT OR REPLACE`, `OR FAIL` and `OR ROLLBACK` return an error.
- More data types parse in `CAST`, `::` and column definitions (accepts more valid SQL).
  - Snowflake: `SELECT x::ARRAY`, `CAST(x AS ARRAY)` and `CAST(x AS ARRAY(INT))`. ClickHouse still requires `Array(T)`; a bare `CAST(x AS ARRAY)` stays an error there.
  - ClickHouse: nested parametrised types such as `CAST(x AS Array(String))`, `y::Array(UInt8)`,
    `CAST(x AS Nullable(Decimal(18, 4)))`, `DateTime64(3, 'UTC')`, `Map(K, V)`, `Tuple(a UInt8)` and `Enum8('a' = 1)`.
    The dialect must be set explicitly; with no dialect `DECIMAL(,2)` and `DECIMAL('x')` stay errors. Snowflake takes nested parameters only on its
    structured types (`ARRAY(T)`, `OBJECT(...)`, `MAP(K, V)`, `VECTOR(T, n)`), SQL Server only in a `Type::Member(args)` call, and BigQuery
    only as `ARRAY<T>` (a bare `ARRAY` or `ARRAY(T)` is an error there).
  - PostgreSQL / Redshift: the SQL-standard postfix form `CAST(x AS int ARRAY)` and `x::int ARRAY[3]` (not in the generic dialect).
  - SQL Server: static member calls with signed or expression arguments, e.g. `SELECT geography::Point(47.6, -122.3, 4326)`.
    `Type::Member(args)` is kept as a static call (it was rewritten as `CAST(geography AS Point(...))`, which is not T-SQL;
    this also fixes the non-negative form `geography::Point(47.6, 122.3, 4326)`, so its formatted output changes).
    SQL Server has no `::` cast, so `x::varchar(2)` is a static member too (see the SQL Server `::` entries).
    A type parameter list in `CAST` (`CAST(x AS numeric(10, -2))`) stays an error in every dialect, as in v1.18
    (column definitions are unchanged).
  - SQLite: a column type is any sequence of identifiers optionally followed by `(n[, m])`, per SQLite's type-affinity rules,
    e.g. `CREATE TABLE t (a UNSIGNED BIG INT, b INTEGER name TEXT)`. Such types are written back unquoted and unchanged
    (`b FOO BAR(10, 2)`). Words that start a column constraint (`GENERATED`, `DEFERRABLE`, `INITIALLY`, ...) never join the type,
    so `a INT DEFERRABLE INITIALLY DEFERRED` formats as before.
- Transpiling constructs that exist only in the source dialect now fails with a clear error instead of emitting them unchanged:
  SQL Server static member calls, Snowflake `ARRAY`, ClickHouse nested types (`Array(T)`, `Nullable(T)`, `DateTime64(3, 'UTC')`, ...)
  and SQLite free-form column types, whenever the target dialect differs.
- Parsing non-SQLite SQL under `--dialect sqlite` can now fail at a later position, or succeed where SQLite's grammar allows it,
  because SQLite type names are free-form (5 `[sqlite]` cells of the parse golden for foreign-dialect corpus files).
- Parse cursor, replication, backup, audit and object-description statements that were rejected with "expected statement", keeping their text as written (`UtilityStatement`) and gated per dialect:
  - PostgreSQL, Redshift and no dialect: `FETCH [direction] FROM c`, `MOVE ... IN c`, `CLOSE c | ALL`. PostgreSQL also: `SECURITY LABEL ON ...`, `IMPORT FOREIGN SCHEMA ...`, `REASSIGN OWNED BY ... TO ...`.
  - MySQL and MariaDB: `START | STOP REPLICA | SLAVE | GROUP_REPLICATION` (and `STOP ALL SLAVES`), `CHANGE REPLICATION SOURCE | FILTER ...`, `CHANGE MASTER TO ...`, `SHUTDOWN`, `BINLOG '...'`, `CACHE INDEX ...`, and `EXPLAIN FOR CONNECTION 12`.
  - SQL Server: `RESTORE DATABASE | LOG | FILELISTONLY | ...`, `RECONFIGURE [WITH OVERRIDE]`, `ENABLE | DISABLE TRIGGER ...`, `SHUTDOWN`. They also end at the next statement without a `;`, like the other T-SQL utility statements.
  - Oracle: `AUDIT ...` / `NOAUDIT ...`. ClickHouse: `RESTORE TABLE t FROM Disk(...)`. Redshift: `UNLOAD (...) TO ...`. BigQuery: `EXPORT DATA ...`, `ASSERT ...`. Snowflake: `UNSET x`, `CREATE STORAGE | NOTIFICATION | API INTEGRATION ...`.
- `DESCRIBE`/`DESC` accepts a trailing column or pattern in MySQL and MariaDB (`DESC orders status`, `DESCRIBE orders 'wild%'`; new `DescribeStatement.Filter`) and the Snowflake object kinds (`DESCRIBE FILE FORMAT f`, `DESC USER u`, `DESCRIBE STORAGE INTEGRATION s`, ...; recorded in `DescribeStatement.ObjectKind`). In MySQL `DESC user` stays a table name.
- `PRAGMA` accepts signed numbers (`PRAGMA cache_size = -64000`, `= +5`, `(-1)`) and keeps single-quoted arguments quoted (`PRAGMA table_info('customers')` is no longer rewritten to `table_info(customers)`; new `PragmaStatement.ArgQuoted` / `ValueQuoted`). Numeric forms such as `1e3` and `0x10` are written back as numbers instead of strings.
- The `Kind` of `CREATE SECURITY INTEGRATION` is now `CREATE SECURITY INTEGRATION` (was `CREATE SECURITY`), because the INTEGRATION suffix list also covers `CREATE STORAGE | NOTIFICATION | API INTEGRATION`. Code keyed on the old Kind string must be updated.
- Outside SQL Server, `FETCH`, `MOVE`, `CLOSE`, `REASSIGN`, `SECURITY`, `IMPORT`, `START`, `STOP`, `CHANGE`, `SHUTDOWN`, `BINLOG`, `CACHE`, `RESTORE`, `UNLOAD` and `UNSET` statements end at the line end like `SET` and `USE`: a following statement on the next line without `;` is an error (`FETCH 1 FROM c` newline `SELECT 1` reports "expected semicolon or end of statement"). T-SQL `RESTORE` directly after a `SELECT` without `;` is still read as a column alias, as before.
- `fingerprint` `ModeLegacy` output for `PRAGMA` is unchanged from v1.17: `PRAGMA table_info('customers')` still normalises to `PRAGMA table_info(customers)` and `PRAGMA x = 1e3` to `PRAGMA x = '1e3'`.
- A quoted but empty PRAGMA operand (`PRAGMA x = ''`, `PRAGMA x('')`) is written back instead of dropped.
- Opt-in fingerprint folding (#1046): `fingerprint.ModeFolded` (or `gosqlx.WithFingerprintFolding()` for `gosqlx.Normalize` and `gosqlx.Fingerprint`) folds every bind-parameter style (`?`, `?1`, `$1`, `:1`, `:name`, `@p`, `%s`, `%(name)s`, ClickHouse `{name:Type}`) to `?` and drops a sign written directly before a number, so `x = -1`, `x = $1` and `x = 1` share one fingerprint; this includes counts after `LIMIT`, `OFFSET`, `TOP` (SQL Server, Redshift, ClickHouse), `FETCH FIRST`/`NEXT`, window frames (`ROWS -1 PRECEDING`) and cursor `FETCH`/`MOVE`, and the operand after `IS [NOT] DISTINCT FROM`, `NOT BETWEEN`, `SUBSTRING(s FROM`, `SET x TO`, `RETURNING` PostgreSQL `BETWEEN SYMMETRIC` and the PostgreSQL key-exists operator (`data ? %s` matches `data ? $1`), and a signed argument of a function call in DDL (`DEFAULT abs(-1)`), while a signed type modifier (`NUMERIC(5,-2)`) keeps its sign. `-a`, `-(1)`, `-$1` and `a - 1` against `a + 1` stay distinct, also for a column named like a keyword (`SELECT offset - 1`). Declared and assigned names keep their spelling in every list position (`DECLARE @a INT, @b INT`, `SET @a = 1`, `EXEC p @a = 1, @b = 2`, the output argument in `EXEC p @a OUTPUT` and `EXEC p @x = @a OUT`, SQL Server `SELECT @a = 1`); variables that are read fold, including a declared one used as a value and a table variable (`FROM @t`). MySQL `@'x'`, `@"x"` and `` @`x` `` fold like `@x`, and when assigned they are written as `@x`. With the `postgresql` or `redshift` dialect `@a` stays as written, since `@` is the absolute-value operator there. Folded fingerprints start with `v3:` (`fingerprint.VersionFolded`, and `fingerprint.VersionOf` now reports 3 for them). Folding is opt-in: the default mode does not fold, and the only change to default `v2:` values in this release is the three round-trip fixes listed under Fixed; legacy fingerprints are unchanged.
- Parse more engine syntax, each only in the dialects whose engine accepts it (#1048):
  - PostgreSQL and Redshift: `LIKE src` mixed with column definitions in `CREATE TABLE`, in any order. PostgreSQL: `xmlelement(name n, xmlattributes(...), ...)` and `xmlforest(...)`.
  - Oracle: the `MODEL` clause (kept as text in the new `ast.ModelClause`); column `ENCRYPT ...`, `DEFAULT ON NULL FOR INSERT ONLY | FOR INSERT AND UPDATE`, `VISIBLE` / `INVISIBLE`, and a virtual column with no data type (`b AS (a * 2)`); `XMLELEMENT` with `EVALNAME`, `[NO]ENTITYESCAPING`, and `XMLATTRIBUTES` aliases without `AS`.
  - Redshift: column `ENCODE`, `DISTKEY`, `SORTKEY`, `IDENTITY(seed, step)` and `COLLATE CASE_INSENSITIVE`, in any order with the other column options.
  - MySQL and MariaDB: a character-set introducer before a hex or bit literal (`_binary 0x41`, `_latin1 X'41'`, `_binary b'1'`); `ALTER ALGORITHM = .. | DEFINER = .. | SQL SECURITY .. VIEW` and `ALTER DEFINER = .. EVENT`.
  - MariaDB: `BEGIN NOT ATOMIC ... END` with `IF`, `WHILE` and other compound statements inside, and the `sql_mode=ORACLE` blocks `BEGIN stmt; ... END`, `DECLARE ...; BEGIN ... END` and `CREATE TRIGGER ... FOR EACH ROW DECLARE ...; BEGIN ... END`, each as one statement, with `<<label>>` labels inside.
  - SQL Server: `ALTER TABLE t ADD PERIOD FOR SYSTEM_TIME (s, e)`, alone or after the columns of the same `ADD`, and `DROP PERIOD FOR SYSTEM_TIME`.
  - ClickHouse column matchers: `* LIKE 'p'`, `EXCEPT STRICT (c)`, `EXCEPT ('regexp')`, `REPLACE STRICT (...)` and `APPLY f`.
  - BigQuery: `SELECT AS STRUCT | VALUE`; `IGNORE NULLS`, `RESPECT NULLS`, `HAVING MAX | MIN` and `LIMIT` inside aggregate calls; dashed project and table names (`my-project.d.t`) in queries, DML and DDL object names (`DROP`, `TRUNCATE`, `ALTER TABLE`, `CREATE VIEW`, `CREATE INDEX ... ON`, `REFERENCES`), but not in `CALL`; `FOR SYSTEM_TIME AS OF`; `DELETE t` and `INSERT t` without `FROM` / `INTO`; `MERGE ... INSERT ROW`; `ML.PREDICT(MODEL m, TABLE t)`; `CAST(x AS STRING FORMAT 'fmt')`.
  - BigQuery scripting: `BEGIN ... [EXCEPTION WHEN ERROR THEN ...] END`, `IF ... ELSEIF ... END IF`, `LOOP`, `WHILE ... DO`, `REPEAT ... UNTIL`, `FOR x IN (query) DO`, `CASE` statements and labels (`lbl: LOOP ... END LOOP lbl`), plus `RETURN` and `RAISE USING MESSAGE = ...`. Each is one statement, kept as written; `SplitStatements` agrees. A statement inside must start with a GoogleSQL word, so PL/SQL or T-SQL bodies are still errors.
  - BigQuery DDL: `OPTIONS (name = value, ...)` on `CREATE TABLE`, its columns, `CREATE [MATERIALIZED] VIEW` and `ADD COLUMN`; `ALTER TABLE | VIEW | MATERIALIZED VIEW | SCHEMA ... SET OPTIONS (...)`; `PARTITION BY expression`, `CLUSTER BY a, b`; `ARRAY<...>` and `STRUCT<...>` column types.
  - BigQuery bytes literals: `\xhh`, `\Xhh` and `\ooo` in `b'..'` and `B".."` are bytes, and raw bytes (`rb`, `br`, any case) keep the backslash. The value is the bytes, and `SQL()` writes them back as `\xhh`.
  - MariaDB: `IF`, `WHILE`, `LOOP`, `REPEAT`, `FOR` and `CASE` statements outside a stored program, as MariaDB runs them (no label there). In these and in MariaDB blocks each statement must start with a MariaDB statement word, and the text must fit `sql_mode=DEFAULT` or `sql_mode=ORACLE`, so `WHILE 1 DO this is not sql; END WHILE` or a bare `LEAVE;` is an error, as on the server. `sql_mode=ORACLE` routines and packages: `CREATE FUNCTION f(a IN INT) RETURN INT AS|IS ...`, `CREATE PROCEDURE p(a IN OUT INT) AS|IS ...`, `CREATE PACKAGE [BODY] p AS|IS ... END`. These headers never parse in default mode, so the two modes do not overlap. Default-mode `CREATE PACKAGE p ... END` is one statement too.
  - Oracle: labelled top-level blocks, `<<outer>> BEGIN ... END outer;` and `<<outer>> DECLARE ...; BEGIN ... END outer;`.
- New AST fields: `ast.CreateTableExtras.PartitionExpr` and `ClusterBy` (BigQuery). BigQuery `OPTIONS` is a `TableOption` named `OPTIONS` (`Args` hold `name = value` comparisons), and on a column a `ColumnConstraint` of type `OPTIONS`.
- New AST fields: `ast.SelectExtras.Model` and `SelectAs`, `ast.StarExpression.Like`, `ExcludeStrict`, `ExceptPattern` and `ReplaceStrict`, `ast.FunctionExtras.NullsInside`, `HavingKind`, `Having` and `Limit`, `ast.LiteralExtras.Charset` (also in the literal's JSON), `ast.CastExpression.Format`, `ast.MergeAction.InsertRow`, and `ast.AlterTableOperation.Period`.
- Each new form formats, fingerprints and round-trips through `SQL()` in its own dialect. Transpiling one to a dialect without it is refused with an error that names it; this now also covers MySQL `TIME_FORMAT(...)`.
- Lint results from the MCP `lint_sql` tool, the WASM playground (`gosqlxLint`), the C binding (`gosqlx_lint`) and Python (`pygosqlx.lint`) now carry `error_count`, `warning_count`, `info_count` and `passed`, the `gosqlx lint` pass/fail rule as a boolean (false for a syntax error or an error-severity violation) (#1051). MCP, C and Python run the CLI rules (L001-L010), so `passed` matches the `gosqlx lint` exit code; the playground runs L001-L030, so an error rule such as L011 (DELETE without WHERE) fails there and not in the CLI. `lint_sql`, `gosqlx_lint` and `LintResult` also report `parse_error` for SQL that does not parse; they used to return only the violations, so invalid SQL could look clean. The Go helper is `linter.CountSeverities` with `SeverityCounts.Fails` and `FileResult.Fails`.
- SQL Server: CLR properties and methods on the result of a static member call, a method call, a variable, a cast or a parenthesized value: `geography::Point(47.6, -122.3, 4326).Lat`, `geometry::STGeomFromText('POINT(1 2)', 0).STX`, `.STBuffer(1).STArea()`, `@g.Lat`, `@g.Lat.ToString()`, `CAST(x AS geography).Lat`, `(t.geo).Lat`, `(SELECT geo FROM t).Lat`, also after a sign (`-geography::Point(1, 2, 4326).Lat`). The member name is a word that is not reserved in T-SQL, or a bracketed or quoted name; `.[Lat]` keeps its brackets (`ast.FieldAccessExpression.QuoteStyle`). Each is an `ast.FieldAccessExpression`, so `SQL()` and `format` write it back unchanged. Other dialects are unchanged.
  - `t.geo.Lat` and `t.geo.STDistance(@p)` keep their three-part column and function readings: the syntax cannot tell them from a member of a column.
  - Transpile refuses CLR member access and `(expr).name` from SQL Server, and a composite field `(expr).field` into SQL Server, which would read it as a CLR property, with an `UnsupportedConstructError`.
- Statements that used to parse to a verbatim `ast.UtilityStatement` now parse to typed nodes (#1047). The verbatim scan still decides where each statement starts and ends and whether it is accepted; the typed node is built from the same tokens, and a statement outside the typed grammar stays a `UtilityStatement` as before.
  - `ast.CopyIntoStatement`: Snowflake `COPY INTO` into a table (with a column list) or a stage location, from a stage, a table or a query, with `FILE_FORMAT`, `PATTERN`, `FILES`, `ON_ERROR` and the other options as a typed `[]ast.StatementOption` list (`Option(name)` looks one up).
  - `ast.CreateTriggerStatement` for PostgreSQL, MySQL, MariaDB, SQL Server, Oracle and SQLite: timing, events (`UPDATE OF` columns, DDL and database events), table or scope, `FOR EACH ROW | STATEMENT`, `WHEN`, `REFERENCING`, `FOLLOWS | PRECEDES`, SQL Server `WITH` options and `NOT FOR REPLICATION`, PostgreSQL `EXECUTE FUNCTION | PROCEDURE`, and the body as the statement or block nodes the parser already builds (a PL/SQL or compound body stays a verbatim leaf). It reuses the existing `TriggerEvent`, `TriggerPeriod`, `TriggerReferencing` and `TriggerExecBody` types, which gained `TriggerEventOther` with `TriggerEvent.Name`, `TriggerPeriodFor`, `TriggerPeriodUnspecified` and the `OLD | NEW | PARENT` referencing kinds.
  - `ast.CreateTaskStatement`: Snowflake `CREATE TASK` with `WAREHOUSE`, `SCHEDULE` and other options (`Warehouse()`, `Schedule()`), `AFTER`, `WHEN` and the `AS` statement.
  - `ast.MaterializedViewLogStatement`: Oracle `CREATE MATERIALIZED VIEW LOG` (physical attributes including `STORAGE (...)`, `WITH` items and a column list in any position, `INCLUDING | EXCLUDING NEW VALUES`, `PURGE`, `FOR FAST | SYNCHRONOUS REFRESH`) and `DROP MATERIALIZED VIEW LOG`. Forms Oracle 23ai rejects (for example `NEW VALUES` without `INCLUDING` or `EXCLUDING`, or two column lists) stay a `UtilityStatement`.
  - `ast.AlterCompileStatement`: Oracle `ALTER PACKAGE | PROCEDURE | FUNCTION | TRIGGER | TYPE ... COMPILE [DEBUG] [PACKAGE | SPECIFICATION | BODY] [param = value ...] [REUSE SETTINGS]`.
  - Each node keeps the source text in `Text`, has `SQL()` and `RenderSQL(ast.DDLStyle)`, exposes nested expressions and statements through `Children()` (so `ast.Walk`, `ast.Inspect` and visitors reach trigger and task bodies), is released with the tree, and reports the old statement kind through `ast.StatementKind` (`COPY`, `CREATE TRIGGER`, `CREATE TASK`, `CREATE | DROP MATERIALIZED VIEW LOG`, `ALTER PACKAGE` ...).
  - `ast.SetSourceText` records a node's `Text` together with how the node renders, and `ast.CurrentSourceText` returns that text only while the node still renders the same, so text-based analysis can tell when a parsed node was changed afterwards.
  - `SQL()` of these nodes, as of every node, is dialect-neutral source text in the statement's own spelling. Rendering for a dialect is the formatter's job, and translation is the transpiler's; there is no second, dialect-aware writer.
- Oracle `ROWNUM` is marked on the parsed `ast.Identifier` as a pseudo-column (`Identifier.Pseudo == ast.PseudoColumnRownum`): unquoted and unqualified, under the Oracle dialect only.
- Oracle `DROP MATERIALIZED VIEW LOG ON [schema.]table` is accepted under the Oracle dialect (checked on Oracle 23ai); it was a parse error.
- Snowflake `FROM` accepts a qualified stage (`@db.schema.stage/path`), the user stage (`@~`) and a table stage (`@%table`); only `@stage[/path]` parsed before. A stage reference is marked with `TableReference.Stage`.
- The parser accepts a parenthesized `VALUES` statement, `(VALUES (1), (2))`, optionally followed by `UNION`, `ORDER BY` or `LIMIT`, for PostgreSQL and MariaDB, and `(VALUES ROW(1), ROW(2))` for MySQL. All three engines run it.
- The MariaDB parser accepts the table options `ENCRYPTED=YES|NO` and `ENCRYPTION_KEY_ID=n`.
- `ast.TableOption` and `ast.AlterTableOperation` have a new `Pos` field with the position of the option's or action's first word. As with every field added to an AST struct, code that builds these structs with unkeyed composite literals (`ast.TableOption{"ENGINE", ...}`) no longer compiles; name the fields (`ast.TableOption{Name: "ENGINE", ...}`), which `go vet` already asks for. Keyed literals and code that only reads the structs are unaffected.

### Changed
- JSON output from the CLI (`parse`, `validate`, `-f json`, SARIF), the MCP server and the LSP server now writes the replacement character for invalid UTF-8 in a string as the raw character U+FFFD instead of the escape `\ufffd`. This comes from Go 1.27's `encoding/json`, which runs on the v2 engine by default. The decoded strings are identical, and all other bytes are unchanged; a goldens test now pins the CLI's JSON and SARIF bytes. The LSP server still accepts messages with invalid UTF-8 (replaced with U+FFFD) or duplicate keys (the last one wins), as before.
- CI, the release pipeline, the GitHub Action and the documentation move to Go 1.27; golangci-lint moves to v2.15.0. The pinned benchmark toolchain (`PERF_GO_VERSION`) is now 1.27.5 and the arm64 allocation baseline was re-recorded with it, covering 82 benchmarks (previously 26).
- The tutorial example modules (`examples/tutorials/*`) build again against the current API, and the docs that copy them are corrected; CI now builds and vets them on every run.
- The MCP HTTP server (`gosqlx-mcp` and `mcp.Server.Start`) now accepts at most 64 header values per request, down from the `net/http` default of 500, and answers requests over the limit with `431 Request Header Fields Too Large` before authentication or rate limiting runs. MCP clients and reverse proxies send far fewer headers than that.
- The shipped binaries are larger because of the new grammar, transpile rules and checks in this release (measured with `scripts/perf/size-budget.sh` on one darwin/arm64 machine with Go 1.27.4, this release against v1.18.2 built with the same toolchain; the release build uses Go 1.27.5, so its absolute sizes differ slightly):
  - Playground WASM (`gosqlx.wasm`): 13.68 MB to 16.43 MB (+2.75 MB, +20%); gzip -9: 3.36 MB to 4.00 MB (+0.64 MB, +19%).
  - C shared library behind `pygosqlx` (darwin/arm64): 7.16 MB to 9.19 MB (+28%).
  - `gosqlx` CLI (darwin/arm64): 12.11 MB to 14.90 MB (+23%).
- Dialect names are resolved by one function, `keywords.ResolveDialect`, on every surface (CLI, WASM, C/Python bindings, MCP, LSP) and every library entry point that takes a dialect name (`gosqlx.ParseWithDialect`, `FormatWithDialect`, `LintWithDialect`, `gosqlx.WithDialect`, `parser.ParseWithDialect`/`ValidateWithDialect`, `fingerprint.Options.Dialect`, `transpiler.Transpile`, `highlight.WithDialect`, `SplitStatements`, `Tokenizer.SetDialect`, `Linter.SetDialect`, the config files).
  - Names are case-insensitive and every alias any entry point accepted before works everywhere: `postgres`, `pg` (PostgreSQL), `mssql`, `tsql`, `sql-server`, `sql_server` (SQL Server), `sqlite3` (SQLite), `plsql`, `pl/sql` (Oracle), `ch` (ClickHouse), `bq` (BigQuery), `ansi`, `standard` (generic), for example `gosqlx validate --dialect PostgreSQL 'select 1'` and `pygosqlx.validate('SELECT 1', dialect='mssql')`.
  - `gosqlx transpile --from/--to` accepts all 11 dialects, including `generic`, `bigquery` and `redshift`. Pairs without dedicated rewrite rules fail closed or reformat as before.
  - `--dialect` help text and error messages list the aliases; the root help lists all 11 dialects.
  - WASM: an unknown dialect name (for example `gosqlxValidate(sql, "mysq")`) now returns an error instead of silently using the generic dialect. Highlighting still falls back to the default keyword set.
  - `gosqlx validate --list-dialects` now also prints the aliases, after the 11 dialect names, as `# alias pg = postgresql` comment lines.
  - MCP `validate_sql` and `parse_sql` resolve names the same way and return an error result listing the valid names for an unknown dialect (before: `validate_sql` returned `valid: false`). The LSP server shows a `window/showMessage` warning for an unknown `dialect` in initializationOptions or configuration and falls back to generic.
  - The C binding and Python accept the same casing and aliases; `pygosqlx.validate(sql, dialect="MySQL")` no longer raises `UnsupportedDialectError`.
  - There is one alias table (`dialect.AliasNames`), the union of the CLI aliases and the aliases `dialect.Parse` accepted, so no entry point rejects a name it accepted before. The `dialect.Parse`-only aliases (`ch`, `bq`, `ansi`, `standard`, `plsql`, `pl/sql`, `sql_server`) are now also accepted by `--dialect`, MCP, LSP, WASM, the C binding and Python. `transpiler.Transpile` now rejects an unknown target dialect instead of treating it as generic.
- Documentation and help text now describe the real behaviour of the CLI and the dialect support.
  - `gosqlx lint --help` and `docs/CLI_GUIDE.md` say that the command runs only L001-L010; L011-L030 run from the Go library (`gosqlx.Lint`) and the WASM playground.
  - Removed commands and flags that never existed from the guides (`gosqlx security scan`, `analyze --security-only/--min-severity`, `parse --pretty`, `validate --security`, `format --config/--diff`, `action --fail-on`, `analyze` over several files). Use `analyze --security` or `lint --security` for the scanner.
  - `docs/CLI_GUIDE.md` shows the real `parse -f json` path (`.results.ast.statements[0]`) and the real `-f tree`/`-f table` output (use `--tree` for the drawn tree); `validate.pattern` examples no longer use `**/*.sql`, which matches nothing.
  - `docs/SQL_COMPATIBILITY.md` labels the per-dialect pass rates as project-corpus metrics, lists verbatim procedural code (routines, triggers, events, PL/SQL, T-SQL blocks), and corrects the MySQL, MariaDB, SQL Server, Oracle, SQLite and Snowflake rows (sequences, `FOR SYSTEM_TIME`, `CONNECT BY` under mariadb, `APPLY`, `DESCRIBE` kinds).
  - ChatGPT app docs and the VS Code extension README list all 11 dialects; the extension README says the `gosqlx` binary is bundled.
  - Merge order: this documentation describes the behaviour of the code groups (cli-ux glob and directory arguments, lint config loading, cli-arguments dialect resolver and aliases, validate-unchecked "not fully checked" reporting, lexer-and-dialect-gates for ClickHouse `<=>`/`QUALIFY`). Merge it after them; examples for those features fail on a build of `main` alone.
- Documented limitation: PostgreSQL `COPY`, `CREATE EVENT TRIGGER` and stored procedure and function bodies are parsed as utility statements, so metadata extraction returns no tables, columns or functions for them. Snowflake `COPY INTO` and `CREATE TASK` and `CREATE TRIGGER` parse to typed nodes in this release and their tables are listed (see Breaking Changes). See "Known limitations" in `docs/guides/extract-table-names-from-sql-in-go.md`.
- The documentation of `ast.SelectStatement.Pos` now states the actual rule: the position of the `SELECT` keyword, also for nested and parenthesised queries (subqueries, CTE bodies, set operation operands), except for a whole top-level statement in parentheses such as `(SELECT 1)`, whose `Pos` is the `(` where the statement starts (unchanged from earlier releases). Positions themselves are unchanged.
- `gosqlx validate --strict` (and `validate.strict_mode`) now has a defined meaning: it exits 1 when the input holds procedural code that was accepted as verbatim text and not fully checked. It was previously accepted but had no effect.
- `docs/CLI_GUIDE.md` has two new sections, linked from the transpiler and `gosqlx.Transpile` godoc, the feature tour, the migration guide and the transpiling article. "Semantic rewrites" lists SQL that both dialects accept but the engines evaluate differently and that `transpile` now rewrites (see Behavior Changes). "Semantic differences transpile does not translate" lists the rest, with a portable form for each: ClickHouse `LAG`/`LEAD` and `ROLLUP` subtotals returning the type default instead of NULL when ClickHouse is the source, a `DATE` column plus a number, division of columns, integer casts that round on some engines and truncate on others, division by zero, `CONCAT` and `||` with NULL, Oracle's empty string, case-sensitive `=` and `LIKE`, and string-to-number comparison. Every row was checked on PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, ClickHouse and SQLite.

### Performance
- The lint rules that became more precise in this release no longer cost more than before. Measured against `main` with randomized code layouts, `gosqlx lint` / `LintWithDialect` over the multi-dialect corpus takes about the same time with 0.4% to 2.9% fewer allocations, and the playground's WASM lint call is no slower with fewer allocations.
  - L006 (column alignment) asks the AST only about SELECT lists that span two or more column lines: about 80% faster than on `main`, 6 allocations instead of 4,498 on the corpus.
  - L007 (keyword case) folds case and finds line offsets without allocating: 1,194 allocations to 450.
  - L017 (missing WHERE) walks the tree for outermost SELECTs only when the shared node list holds an unbounded SELECT that is not itself a top-level statement (see the L017 fast-path entry below). `gosqlx.Lint` on a plain `SELECT a FROM t` makes 19 allocations, against 21 in v1.18.2; L017 run alone over the corpus makes 19,904 allocations per operation against 19,122 in v1.18.2.
  - L013 and L029 allocate as they did on `main`, apart from L013's new findings for verbatim `DROP SCHEMA/SEQUENCE/DOMAIN/FUNCTION`.
- Metadata extraction (`ExtractTables`, `ExtractColumns`, `ExtractFunctions`, `ExtractMetadata`) allocates less and runs faster while keeping the accuracy fixes of this release. On the package benchmarks, measured against `main` before these changes, `ExtractFunctions` is about 20% faster with 3 allocations per call instead of 10, `ExtractColumns` about 10% faster with 6 instead of 10, `ExtractMetadata` about 25% faster with 17 instead of 24, and the large real-world query falls from 99 to 59 allocations.
  - Function calls are classified once per call rather than once per argument, and only when columns are collected, so the date-part and `CONVERT` keyword checks cost nothing for ordinary functions.
  - Function call and binary expression children are walked without the slice `Children()` allocates, and small result sets are kept in an inline array instead of a map.
  - `TestExtractMetadataAllocBudget` pins the allocation count of `ExtractMetadata`.
- Win back the parse and validation cost that the new grammar and dialect lexing added in this release, with fewer allocations than before. Measured on an Apple M4 against the v1.18 line on `main` (a99a9e1a) with `scripts/perf/ab.sh` (16 interleaved rounds over 8 randomized code layouts per side, `GOGC=off`, `GOMAXPROCS=1`):
  - `ParseWithDialect` over the medium real-world statements of each of the 8 dialects: time from 3.6% faster to 3.0% slower, with no change significant at the suite's false discovery rate; 2% to 18% fewer bytes and 2% to 20% fewer allocations per operation (PostgreSQL: 583 to 491 allocations, 64.4 KiB to 54.2 KiB).
  - `gosqlx.Parse` on the 11 portable benchmark queries: time from 3.0% faster to 2.5% slower, none significant; the same allocations, and the same bytes except `cte` (+0.75%) and `complex` (+0.3%). Instructions per operation (`cmd/perfdriver`): 0.7% fewer to 2.2% more (`complex`), and 1.7% fewer over the PostgreSQL medium statements.
  - `parser.ValidateWithDialect`: medium statements from 3.5% faster to 0.9% slower with 2% to 18% fewer bytes; one-line statements from 0.5% faster to 3.4% slower (SQLite).
  - Still slower: `FormatWithDialect` (see the formatting entry below for the cost against v1.18.2); a simple `MERGE` parses 6.8% slower at the same instruction count; `data -> 'name'` parses 6.2% slower and executes 2.6% more instructions, from the new cast and call-result handling on JSON operator operands.
- How:
  - CREATE TABLE parses each column definition, column constraint and table constraint into a local value that is copied into the statement's list, instead of allocating each on the heap first. Every column also used to allocate an empty constraint only to find that no further constraint follows.
  - The characteristics after a constraint (`NOT VALID`, `USING INDEX`, `DEFERRABLE`, ...) are not looked for when a `,`, `)` or `;` follows it.
  - `SetClause` keeps the MERGE tuple target `(a, b) = (...)` behind a pointer (`SetClause.Tuple`, a `*SetTuple`), so an ordinary assignment stays 48 bytes instead of 88.
  - A delimited name is checked against the engine's reserved words through a small bit filter, so most names skip the map lookup; the SQL Server `TOP` check looks at the name before parsing the dialect.
  - A plain identifier operand goes straight to the identifier checks, the JSON operator check returns at the end of an operand, postfix `::` casts and typed `TIME`/`TIMESTAMP` literals are screened inline, and a select item followed by `,` skips the alias checks.
  - Nested function calls use less stack per level: 1,664 bytes for each level of `f(g(h(x)))`, against 2,208 on `main`.
  - `Parser` stays in the 352-byte allocation class and `Tokenizer` at 400 bytes, as on `main`, despite the new fields: flags are packed and the T-SQL block scratch is allocated only when a T-SQL block is parsed.
  - `SQL()` and the formatter read INSERT, SELECT, UPDATE, DELETE and literal dialect metadata in place instead of copying it for each field.
  - On invalid input, the check for blank input skips a second tokenization when the input starts with a word, and a tokenizer error is re-checked for an earlier syntax error only when a `;` precedes it.
  - Canonical dialect names skip case folding when they are resolved.
  - Some AST nodes are still larger than on `main` because of new fields: `CreateTableStatement` (384- to 448-byte class), `WithClause` (48 to 64 bytes), `SetOperation` and `BetweenExpression` (80- to 96-byte class), `OrderByExpression` (56 to 64 bytes).
- Keep the `encoding/json` encoding and decoding engine out of the playground WASM. That change alone shrinks the gzipped binary by 11%: 3,381,347 to 3,002,208 bytes with `gzip -9` (13.78 MB to 12.18 MB raw; Go 1.27.4, `-trimpath`).
  - The rest of this release grows it again, so this release's WASM is larger than v1.18.2's: 4,001,447 bytes gzipped (16.43 MB raw) against 3,362,214 (13.68 MB raw) for v1.18.2, both built with `scripts/perf/size-budget.sh` and Go 1.27.4, +19%. The new grammar, transpile rules and checks account for the growth. See also the binary sizes under Changed.
  - WASM responses are written by typed encoders; the AST default and output format changes are listed under Breaking Changes.
  - CI fails if the WASM build links the JSON engine again.
- `security.Scanner.Scan` keeps the new findings of this release without slowing down ordinary queries. On the package benchmarks, measured against `main` before these changes, one-line query scans take 5 to 8% less time with the same allocations, and the multi-dialect corpus scan is 2 to 20% faster. A `UNION SELECT` of a credential column now returns a finding, and building it accounts for that query's extra time and allocations.
  - Comparisons are folded as constants only when both operands are literals or both are column references.
  - Identifiers and literals are not pushed onto the walk stack, and absent clauses are skipped.
  - Column and catalog names in a `UNION` operand are filtered by length and leading bytes before the map lookup.
- `security.Scanner.ScanSQL` keeps the new findings of this release while running faster than before and allocating no more per statement. On the package benchmarks, measured against `main` before these changes, the multi-dialect corpus scan takes 13 to 35% less time with up to 6% fewer allocations, and a 30 KB or 1 MB script takes about 29% less time. A 30 KB script allocates the same bytes (32 to 35 allocations per scan). A 1 MB script allocates 0.7% more bytes once the pooled lexer state is warm (35 to 41 allocations), and 40% more on a cold pool (17.0 MiB to 23.8 MiB, 35 to 57 allocations): the scanner keeps the script's tokens, about 240,000 for 1 MB, in a buffer that is pooled up to 2^18 tokens.
  - Column references in a comparison are compared by their normalized text only when both sides are columns, without building that text for every operand.
  - String literals with doubled quotes (`''`) are unescaped only when a comparison needs their content.
  - The token buffer is sized from the script length before lexing (a quarter of its bytes, at most 2^18 tokens) instead of growing from 64 tokens; this nearly halves a cold 1 MB scan's bytes (46.3 MB to 25.0 MB, 71 to 57 allocations).
  - The assignment-context scratch of each statement (`UPDATE ... SET`) is reused from the pooled lexer state.
  - `TestScanSQLPerStatementAllocs` pins that allocations do not grow with the number of statements in a script.
- `Transpile` and `gosqlx transpile` are 2 to 3.7 times slower than in v1.18, by design: every call now walks the tree for constructs the target lacks and re-parses the rendered SQL with the target dialect's parser (see the transpile-fail-closed entry). Medians of 6 runs of the package benchmarks on one machine, v1.18 `main` against this release:
  - `BenchmarkTranspile`: 1.91 us to 5.92 us (3.1x), 43 to 68 allocations, 2.8 KB to 5.7 KB.
  - `BenchmarkTranspile_SetOpLimit`: 2.57 us to 9.49 us (3.7x), 47 to 71 allocations.
  - `BenchmarkTranspile_SelectOps/mysql2pg`: 24.6 us to 62.0 us (2.5x), 164 to 334 allocations; `pg2mysql`: 30.4 us to 58.6 us (1.9x), 194 to 298 allocations.
  - `BenchmarkTranspile_WideExpression` (a 200-term expression): `OR` and `AND` 59 us to 182 us (3.1x), `||` 88 us to 171 us (1.9x).
  - Parsing, formatting and validation are not affected; only `Transpile` pays for the checks.
- Deeply nested SQL Server `BEGIN...END` and `BEGIN TRY...END CATCH` blocks parse in time linear in their length again. The typed block parser rescanned and re-rendered the whole subtree at every nesting level, so 500 nested `BEGIN` took 79 ms and 99 nested TRY blocks 38 ms (10-40x slower than v1.18.2). The outermost block is now scanned and rendered once and nested blocks reuse the result.
- Lint rule L017 (missing WHERE) skips the outermost-SELECT walk when every
  unbounded SELECT is a top-level statement, which removes three allocations
  from `gosqlx.Lint` on a plain `SELECT ... FROM t` and most of the extra
  allocations L017 gained in v1.19. Findings are unchanged.
- The parser reads a quoted string literal operand (`=` / `LIKE` / `->` /
  `||` operands, VALUES rows) before the prefix-operator, cast and keyword
  probes that cannot match it, so each such literal costs about 75 fewer
  instructions. Trees are unchanged.
- Formatting a statement kept as written (a utility statement laid out from
  its source tokens) re-tokenizes the rendering into the pooled tokenizer's
  scratch buffer and keeps only each token's type, text and offsets, which
  cuts `FormatWithDialect` B/op on the real-world corpus by 4-14% per
  dialect. Output is unchanged.
- Oracle formatting (`gosqlx.FormatWithDialect` and `formatter.Format` with
  the Oracle dialect) parses the tokens it already holds, with the source
  text for the SQL*Plus execute-line check, instead of tokenizing the input a
  second time: about 21% fewer instructions per statement on the Oracle
  real-world corpus. Output is unchanged.
- Restoring source spellings after formatting, when a word may differ,
  builds its word classes from the set it already holds instead of a map of
  upper-cased, cloned strings (52 allocations down to 1 on the SQL Server
  corpus), and a statement kept as written whose source is on one line is
  not re-tokenized for a line layout it cannot have. Output is unchanged.
- Formatting is slower than in v1.18.2, because it now keeps source spellings and case (so formatting keeps the fingerprint) and lays out procedural and verbatim statements from their source. `FormatWithDialect` on the real-world statements of each dialect, v1.18.2 against this release, interleaved A/B on an Apple M4 (`scripts/perf/ab.sh`, 20 rounds over 10 randomized code layouts, benchstat medians):
  - Time: SQL Server +18.2%, Snowflake +12.9%, MySQL +11.6%, MariaDB +10.9%, ClickHouse +10.5%, SQLite +9.9%, PostgreSQL +8.7%, Oracle -7.1% (Oracle no longer tokenizes its input twice); +9.2% geometric mean, every change significant (p < 0.001).
  - Memory is back to about v1.18.2: bytes per operation from -3.6% (ClickHouse) to +6.0% (Oracle), -0.4% geometric mean, and the same or 1-2 fewer allocations per operation (SQL Server 29 to 28).
  - The two costs are restoring source spellings (about 6,250 instructions per SQL Server statement for the check that runs on every statement) and laying out statements kept as written from their source tokens. Parsing, validation and linting are not affected.

### Behavior changes
- `gosqlx format`, the LSP formatter and transpile print SQL Server blocks from the typed nodes, which ends each statement inside a block with `;`: `BEGIN TRY UPDATE a SET x = 1 UPDATE b SET y = 2 END TRY ...` becomes `BEGIN TRY UPDATE a SET x = 1; UPDATE b SET y = 2; END TRY ...`. The output is valid T-SQL with the same meaning.
- Tools that read the AST now see the statements inside SQL Server `BEGIN...END` and TRY...CATCH blocks, which were opaque before (#861):
  - Metadata extraction (`ExtractMetadata`, `ExtractTables`, `ExtractColumns`, `ExtractFunctions`, and so `gosqlx analyze`, the MCP analyze and extract tools, and the C binding) includes the tables, columns and functions used inside blocks, which were returned empty before. For example, `BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END` now returns tables `[t1 t2 t3]` and columns `[a id x]`.
  - The linter checks the statements inside blocks as it does at top level, so blocks can now report findings they did not before: for example `BEGIN UPDATE t SET a = 1 END` reports L012 (UPDATE without WHERE), and L011, L013, L016 and L017 apply to DELETE, DROP and SELECT inside blocks.
  - Security scanner findings are unchanged.
- `gosqlx analyze` no longer reports `JOIN_WITHOUT_CONDITION` or `CARTESIAN_PRODUCT` for a source that is evaluated per row of the tables before it, because such a join has no condition to add: `CROSS JOIN LATERAL (...)` and `, LATERAL (...)` (PostgreSQL), `CROSS APPLY` and `OUTER APPLY` (SQL Server), and table functions such as `generate_series(1, 3)`, `jsonb_array_elements(t.j)` and `UNNEST(t.arr)`. The score and grade of such queries rise accordingly.
  - Example: `gosqlx analyze --dialect sqlserver "SELECT * FROM t CROSS APPLY (SELECT * FROM u WHERE u.id = t.id) x"` used to report a HIGH `JOIN_WITHOUT_CONDITION` issue and now reports none.
  - A plain `CROSS JOIN u` and a comma join of two tables (`FROM t, u`) are still reported.
- BigQuery: a double-quoted `"..."` is now a string literal, as in BigQuery, instead of a delimited name. `SELECT * FROM t WHERE x = "abc"` compared `x` with a column named `abc` and was formatted and transpiled as `x = abc`; it now compares `x` with the text `abc` and formats as `x = 'abc'`.
  - The AST node for `"abc"` changes from `ast.Identifier` to `ast.LiteralValue` (`Type` `string`) under `bigquery` only; every other dialect still reads it as a name.
  - The tokenizer returns `TokenTypeSingleQuotedString` (with `Quote` `"`) for it under `bigquery`; triple-quoted strings (`"""a"""`, `'''a'''`) keep their `TokenTypeTripleDoubleQuotedString` / `TokenTypeTripleSingleQuotedString` types, now with backslash escapes decoded, and are accepted in expressions.
  - BigQuery SQL that used `"..."` as a table or column name, for example `FROM "users"` or `SELECT "id"."x"`, is no longer accepted: BigQuery itself rejects it (use backticks).
- BigQuery: `?` is a positional parameter (no longer the PostgreSQL JSON existence operator) and `#` starts a line comment, as in BigQuery. `data ? 'k'` is rejected under `bigquery`.
- Tokenizer and highlighter output for SQL read as `bigquery` changes accordingly (`goldens` cells for the `bigquery` dialect only).
- BigQuery output writes a quote inside a string as `\'`, because BigQuery reads a doubled `''` as two adjacent literals. `SELECT "it's"` formats as `SELECT 'it\'s'` (before, the value `it's` was written as `'it''s'`, which BigQuery reads differently, and the CLI refused to format it); transpiling `SELECT 'it''s'` from PostgreSQL, MySQL or SQLite to `bigquery` writes `SELECT 'it\'s'` as well. A new `ast.LiteralExtras.BackslashQuote` field (and the matching `BackslashQuote` key in the literal's JSON) records this for strings the parser reads under `bigquery`. Output for every other dialect is unchanged.
- Fingerprints do not move: `pkg/fingerprint` still sees BigQuery input the way earlier versions did (`#` is not a comment, `r` and `b` are words before a string), so stored `v2:` fingerprints for dialect `bigquery` keep their values. It does so through an internal tokenizer hook; the public tokenizer API is unchanged. Legacy-mode (`ModeLegacy`) fingerprints for an explicit dialect are computed by parsing and formatting and follow the parser (they have no v1.17 guarantee with an explicit dialect): a statement that used `"..."` as a name, and a string that holds a quote (written `\'` now), produce a different or no value under `bigquery`.
- The `::` cast now binds tighter than every binary and prefix operator, as in PostgreSQL, so formatting and `SQL()` no longer change what a query means.
  - Before, the parser hoisted a cast over the PostgreSQL JSON and containment operators (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `#-`, `?`, `?|`, `?&`): `metadata @> '{}'::jsonb` became `CAST(metadata @> '{}' AS jsonb)`, which PostgreSQL rejects or evaluates differently. It now parses as `metadata @> CAST('{}' AS jsonb)`, and `a -> 'x'::text` as `a -> CAST('x' AS text)`.
  - A cast after a prefix sign now belongs to the operand: `-z::int` is `-CAST(z AS int)` instead of `CAST(-z AS int)`.
  - The AST shape changes for these inputs only: the `CastExpression` moves from the root of the operator expression to its right operand (or inside the `UnaryExpression`). Code that walks the tree and looked for a cast at the root of `a @> b::t` must look at the right operand instead. Other dialects get the same shape for their JSON arrows (`a -> b::int`).
  - `format` and `transpile` output changes with it: `-z::int` or `~a::int` now renders `-CAST(z AS int)` instead of `CAST(-z AS int)`, which is what PostgreSQL evaluates.
  - `fingerprint.ModeLegacy` (the stored v1.17 fingerprints) is unchanged: it parses with the new `parser.WithLegacyExpressionShapes()` option, so `data @> '{}'::jsonb`, `-z::int` and `IN (VALUES (1), (2))` keep their old normal forms and hashes. The default `ModeTokens` fingerprints never depended on the tree and are unchanged too.
- `BETWEEN symmetric ...` and `BETWEEN asymmetric ...` read the word as the keyword in PostgreSQL and the generic dialect whenever `AND` does not follow it directly, as PostgreSQL does (both words are reserved there). In the generic dialect a column or function named `asymmetric` right after `BETWEEN` (`a BETWEEN asymmetric (1) AND 5`) used to parse as that name and now parses as the keyword followed by `(1)`. Other dialects are unchanged.
- `transpile` refuses engine-specific predicates the target lacks instead of copying them: `BETWEEN SYMMETRIC` and `OPERATOR(...)`, `OVERLAPS` (PostgreSQL only), `IS NAN`/`IS INFINITE` (Oracle only), `IS JSON` (PostgreSQL and Oracle), `MEMBER OF` (MySQL only), `= ANY (list)` (Oracle only), `WHERE CURRENT OF` (PostgreSQL, Oracle, SQL Server) and ClickHouse's `IN` without parentheses. ClickHouse `GLOBAL IN (...)` to any other dialect now fails with `GLOBAL IN cannot be transpiled to <dialect>` where it used to emit SQL the target rejects.
- `ast.BetweenExpression` gains `Symmetry` and `ast.AnyAllExpression` gains `List`. Code that marshals the tree with `encoding/json` gets these two extra fields on every `BETWEEN` and `ANY`/`ALL` (empty when unused); the AST has no JSON tags by design, and the CLI, MCP and WASM `parse` JSON output is unchanged.
- The C binding and `pygosqlx` now name T-SQL blocks and procedural statements by their statement kind in `statement_types` instead of `OTHER`. This applies to every statement without a dedicated C-binding constant, not only T-SQL blocks: for example `SELECT 1 UNION SELECT 2` is now `UNION`, `VALUES (1)` is `VALUES`, `ALTER TABLE t ADD c int` is `ALTER`, `CREATE SEQUENCE s` is `CREATE_SEQUENCE` and `REFRESH MATERIALIZED VIEW v` is `REFRESH_MATERIALIZED_VIEW`. Code matching on `OTHER` must handle these names.
  - Names use upper-snake style: `BEGIN`, `BEGIN_TRY`, `IF`, `WHILE`, `LABEL`, `EXEC`, and so on.
  - Example: `pygosqlx.parse("BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH", dialect="sqlserver").statement_types` is now `["BEGIN_TRY"]` (was `["OTHER"]`). `OTHER` remains only for statements with no kind.
- Input with no statements (empty, whitespace-only, comment-only or a lone `;`) is now valid with zero statements in the C binding, `pygosqlx` and the WASM bridge, matching `gosqlx validate`.
  - Example: `validate_detailed("-- c")` was an `E2005` error and is now valid; `parse("")` returns `statement_count == 0` (it raised `ParseError`) and `format("")` returns `""` (it raised `FormatError`); formatting no-statement input returns the input unchanged, so `-- keep` and MySQL `/*! SET x=1 */` are preserved, as in the CLI. The WASM `gosqlxValidate`, `gosqlxParse`, `gosqlxFormat` and `gosqlxLint` (lone `;` no longer reports E2005) follow the same rule.
  - The library `gosqlx.Validate`, `Parse` and `Format` accept the same input (see the no-statements entry); only the low-level `parser.Validate` / `parser.ValidateWithDialect` still report E2005 for it.
- The C binding and `pygosqlx` resolve dialect names with the shared `keywords.ResolveDialect`: names are case-insensitive (`MySQL`, `SQLServer` now work) and the aliases are accepted (`postgres`, `pg`, `mssql`, `tsql`, ...; see the dialect-aliases entry). Unknown names keep reporting `E4002`, now with the list of valid names and aliases.
- An invalid `.gosqlx.yml` (unreadable, malformed YAML, or a value out of range such as `format.indent: 99` or `validate.dialect: klingon`) is now an error that names the file and exits 1 for `validate`, `format`, `parse`, `analyze` and `lint`; it used to be ignored silently and the defaults used. Fix or remove the file.
- `-f/--format` with a value the command does not support (`gosqlx -f xml parse 'select 1'`) is a usage error instead of silently falling back to text. `format -i` together with `-o` is a usage error instead of ignoring `-o`.
- `parse` of input with no statements (empty file, whitespace, comments only, or a lone `;`) now succeeds with an empty statement list instead of failing with `no SQL statements found`; `validate`, `format` and `lint` accept the same input (a lone `;` used to be a syntax error). `analyze` prints an empty report and `optimize` still needs a statement (see below). Inline input with no statements is covered by the surface-consistency entry.
- `lint` now reads `.gosqlx.yml`: a broken file is an error and `validate.dialect` is the default dialect (`--dialect` wins). `validate 'inline SQL'` likewise applies `validate.dialect`, so SQL that only the configured dialect accepts (for example `SELECT TOP 5 * FROM t` with `dialect: sqlserver`) is now valid inline.
- An unknown or misspelled key in `.gosqlx.yml` (for example `validation:` instead of `validate:`, or a top-level `dialect:`) is still ignored, but now prints a warning on stderr naming the file, the key and its line (`warning: .gosqlx.yml: unknown configuration key dialect (line 1) ignored`); the exit status is unchanged. Malformed YAML and invalid values for known keys are errors, as above. An empty file still means the defaults.
- `analyze` of an empty file, whitespace, comments only or a lone `;` prints an empty report (0 statements, no issues), like `gosqlx.Analyze`, MCP and WASM; it used to fail (`input processing failed:` for an empty file). `optimize` gives `no SQL statements found (input is empty or contains only comments)` for such input instead of `file is empty` or a parse error.
- `format -i` also rewrites a file whose only difference is a missing final newline, so the result always ends in a newline. `format --check` still treats such a file as formatted (unchanged), so it does not start failing CI runs.
- `-f/--format` values are case-insensitive for `validate` too (`-f JSON`), and the rejection message names the valid values.
- Fingerprints with an explicit ClickHouse dialect change for SQL that contains `X'..'` or `B'..'` literals (a G3 exception: the old reading was wrong). The ClickHouse tokenizer now reads `X'4D'` and `b'101'` as one hex or bit string literal (see the target-parser-gaps entry) instead of the name `X` followed by a string.
  - `ModeTokens` (the default, `v2:`) with `Dialect: clickhouse`: `SELECT X'4D', B'101' FROM t` normalises to `SELECT ?, ? FROM t` (it was `SELECT X ?, B ? FROM t`), the same as without a dialect, so the stored `v2:` value for such a statement changes. Fingerprints without a dialect, and ClickHouse SQL without these literals, are unchanged.
  - `ModeLegacy` with `Dialect: clickhouse`: such statements now normalise (`SELECT ?, ? FROM t`) instead of failing with a parse error.
- Formatting for Oracle (`gosqlx format --dialect oracle`, `gosqlx.FormatWithDialect`, `formatter.FormatAST` with `Dialect: "oracle"`, the LSP, MCP `format_sql`, WASM and the C binding) keeps the `;` after an Oracle PL/SQL unit even when it is the last statement and `AddSemicolon` is off: `BEGIN NULL; END;` and `CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;` used to come out as `... END`, which Oracle compiles with PLS-00103.
  - The units are anonymous `BEGIN`/`DECLARE` blocks and `CREATE [OR REPLACE] PROCEDURE`, `FUNCTION`, `PACKAGE [BODY]`, `TRIGGER` and `TYPE [BODY]`, call specifications (`AS LANGUAGE C ...`) included. They are recognised by their statement kind in the AST, not by their text. A `CREATE TYPE` specification compiles either way and keeps its `;` too.
  - The same rule now decides the `;` before an Oracle `/` execute line, so a call specification or a `CREATE TYPE` before `/` keeps its `;` as well.
  - Other dialects accept a routine, trigger or block without a final `;`, so the last statement still gets none. SQL Server keeps the `;` after a `MERGE` (see `format-merge-terminator`).
  - `transpile --to oracle` output of a routine, trigger or type that is passed through as written now ends with `;` for the same reason.
  - New API: `formatter.RequiresTerminator`, `formatter.TerminatedStatements` and the `CommentLayout.Terminated` field, for callers that join rendered statements themselves.
- Formatting keeps more quotes than before, always where dropping them would change the meaning.
  - A delimited name that is a reserved word of the dialect it was written in keeps its delimiters: `"window"`, `"returning"` (PostgreSQL), `[Open]`, `[File]` (SQL Server), `"DATE"`, `"SIZE"` (Oracle), `"key"` (MySQL). Delimited names that are not reserved still lose their quotes (`"name"` becomes `name` in PostgreSQL).
  - In MySQL, MariaDB, SQLite and BigQuery a double-quoted token that stands alone in an expression keeps its quotes (`WHERE name = "Bob"`). Qualified names (`"t"."c"`) and aliases are unchanged.
  - A keyword alias written bare in the source (`AS share`, `AS next`) is written bare, not quoted.
  - Fingerprints are unchanged. `Normalize`, `Fingerprint` and the legacy mode still produce byte-identical output for every input (stored fingerprints stay valid): for example `SELECT a AS share` still normalizes to `SELECT a AS "share"` and a delimited `"window"` to `window`. They parse with `parser.WithStableNameMarks()`, which keeps the name marks of the previous release.
  - A MySQL or MariaDB string literal written with a real line break is written with the line break itself, not `\n`. A literal written with an escape (`'a\nb'`, `LINES TERMINATED BY '\n'`) keeps the escape, as before. Backslashes are still doubled. A lone carriage return written raw is not detected and is still written `\r`.
  - `parse -f json` output is unchanged. `NameQuote` still records five parts; a whole-path mark for a BigQuery `` `a.b.c` `` token shares the fifth part's bit and is valid for tokens with at most three dots.
  - `ast.AST` has new methods `NoteLostNameDelimiter` and `LostNameDelimiter` (nothing is noted for ordinary input; the tree does not grow), `parser.WithStableNameMarks()` is a new option, and `dialect.StringEscapeBigQuery` is a new escape mode.
  - `gosqlx transpile` from MySQL to MySQL writes a lone double-quoted token with backticks. It was written bare before; both read as a column and not the original string, see the open item on transpiling string-or-identifier tokens.
  - Transpiling to another dialect never keeps a reserved-word alias bare: `gosqlx transpile --from mysql --to oracle "SELECT 1 AS share FROM t"` still gives `AS "share"` (SHARE is reserved in Oracle), as do PostgreSQL, SQL Server, MySQL and Snowflake targets. The bare form is kept only when formatting within the dialect that accepted it.
  - BigQuery string escapes `\uhhhh`, `\Uhhhhhhhh` and `\ooo` are decoded only when they name a character that can be written back (non-NUL, not a surrogate, ASCII for octal). Any other form (`\ud800`, `\u0000`, `\377`, `\777`, `\000`) is handled exactly as before, so no input that was accepted is rejected and fingerprints of such input are unchanged.
  - BigQuery has no doubled-quote escape, so `'a''b'` (read as the one value `a'b`) is now written `'a\'b'`; it was written back as `'a''b'`. The new text is valid BigQuery and reads as the same value.
  - The refusal for a name whose delimiters cannot be kept now names the start of the name, for example `the name at line 1, column 15`.
- `formatter.FormatStatement` and `formatter.FormatStatementChecked` with `Dialect: "oracle"` now end an Oracle PL/SQL unit with `;` even when `AddSemicolon` is off, the same `formatter.RequiresTerminator` rule `formatter.FormatAST`, `gosqlx.Format`, the CLI, LSP, MCP, WASM and the C binding already apply. A per-statement render of `BEGIN NULL; END;` used to come out as `BEGIN NULL; END`, which Oracle compiles with PLS-00103.
  - `transform.FormatSQLWithDialect(stmt, keywords.DialectOracle)` follows, since it renders through `FormatStatementChecked`.
  - `formatter.JoinWithComments` and `formatter.JoinASTWithComments` write no second `;` after a statement that `CommentLayout.Terminated` marks and that already ends with one, so joining such parts never produces `END;;`.
  - Other statements and dialects are unchanged.
- A select item followed by a second word now parses as an aliased expression instead of failing, so `SELECT id name email FROM t` is still an error but `SELECT id name FROM t` is valid; the missing-comma mistake `SELECT a b FROM t` (meant `a, b`) is no longer reported as a syntax error. This matches every supported engine.
- In SQL Server scripts without semicolons, a select item followed on the next line by a statement word the parser does not support (`RECONFIGURE`, `SHUTDOWN`, `REVERT`, `KILL`, `CHECKPOINT`, `SETUSER`, `READTEXT`; `THROW` is supported and starts its own statement) is not read as an alias: the script is rejected as before instead of silently absorbing the statement. `SELECT a TABLESAMPLE` is still an error in every dialect. Other unreserved words that SQL Server itself accepts as bare aliases (`SELECT a name`) are aliases.
- L007 reports nothing for SQL the tokenizer rejects (an unterminated string, for example); the syntax error is still reported and `--auto-fix` leaves such text unchanged. Before, keyword case was checked on the raw text of invalid SQL.
- `Linter.SetDialect` now replaces rules that implement the new `linter.DialectAware` interface (L007) with copies bound to the dialect, so the rules returned by `Linter.Rules()` apply that dialect's case rules in `Fix`.
- New helpers: `linter.FirstLocation` (first set location, never 0:0) and `Context.FindWord` (position of a name that has no span of its own).
- The JSON AST output (`internal/astjson`, used by the WASM, MCP and library AST JSON v1) now includes a `Pos` field on every `SelectStatement`, for example `"Pos":{"Line":1,"Column":12}`. For a WITH-led statement the outer `SelectStatement.Pos` is the position of the outer `SELECT` keyword, not of `WITH`. Consumers that compare AST JSON byte for byte will see this addition.
- LSP `textDocument/documentSymbol` shows the statement kind in `detail` for statements without a dedicated label, instead of a Go type name.
  - For example, SQL Server `BEGIN TRY ... END CATCH` now reports `BEGIN TRY` (previously `*ast.TryCatchStatement`), and `BEGIN ... END` reports `BEGIN`. `IF`, `WHILE`, `DECLARE` and other typed T-SQL statements report their leading keyword.
  - Symbol and diagnostic columns are now UTF-16 code units, as the protocol requires, so ranges on lines containing non-ASCII text move to match what editors count.
- MySQL and MariaDB read `--` as a comment opener only when whitespace, a control character or the end of the input follows, as both engines do. Before, GoSQLX treated every `--` as a comment, which silently changed the meaning of arithmetic:
  - `SELECT a FROM t WHERE b = 10--5 AND c = 1` is now `b = 10 - -5` (it dropped `--5 AND c = 1` before), and `SELECT 1 --1` is `1 - -1`, as the engine computes it.
  - A comment written without a space, such as `--comment` or `SELECT 1;--done`, is no longer a comment in these two dialects. The engines read the dashes as two minus signs, and so does GoSQLX now: `SELECT 1 --comment` is `1 - -comment` (a column named `comment`), and a statement that starts with `--comment` or ends in `;--done` is an error, where the text used to be dropped silently. Write `-- comment`. `#` comments and `/* */` comments are unchanged, and every other dialect keeps `--` as a comment whatever follows.
  - The statement splitter (`SplitStatements`) applies the same rule, so a `;` after `10--5` still ends the statement.
- PostgreSQL and SQL Server nest block comments, as the engines do: `SELECT 1 /* a /* b */ c */` is one comment, and a comment with an unmatched inner `/*` is an unterminated-comment error (E1009). MySQL, MariaDB, SQLite, Oracle and the generic dialect end a comment at the first `*/`, as before. `SplitStatements` follows the same nesting rule for SQL Server.
- MySQL and MariaDB executable comments (`/*! ... */`, `/*!50503 ... */` and MariaDB's `/*M!100100 ... */`) are parsed as the SQL they contain, because the engines execute them. `/*!50503 SET NAMES utf8mb4 */` is now a `SET` statement instead of an empty statement (E2005), and `SELECT /*!50000 SQL_NO_CACHE */ a FROM t` has the `SQL_NO_CACHE` modifier. A version is exactly five or six digits, so `/*!12 1 */` holds `12 1`. The tokenizer does not know the server version, so it compares the version with fixed reference versions (MySQL 9.9 for five digits, MariaDB 12.9 for six); a newer one, such as the idiomatic `/*!99999 FROM nonexist */` or `/*M!999999 ... */`, is skipped like an ordinary comment. `Tokenizer.ExecutableComments` lists the live ones with their full text, and `Tokenizer.KeepExecutableComments(true)` keeps all of them as ordinary comments. The formatter, the transformer, the fingerprinter, the highlighter and the linter use that mode, so their handling of these comments does not change. An unterminated executable comment is E1009. Callers of `parser.Parse` and the AST see the content as SQL, not the comment (the engine's reading); use `format` to keep a comment as written.
- `format` now keeps a MySQL or MariaDB executable comment verbatim where it can be put back: right after the statement keyword (`SELECT /*!40001 SQL_NO_CACHE */ *`, `INSERT /*!40000 IGNORE */ INTO`), in front of a statement, or at the end of a statement before its `;` (mysqldump's `) ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8 */;`). Before, all of these were refused with `cannot preserve comment`. An executable comment between two clauses (`SELECT a /*!40100 , b */ FROM t`) is still refused with that error, because the formatter lays the clauses out afresh and moving or dropping the comment would change what the statement does. A statement that consists only of one executable comment and a `;` (`/*!40101 SET NAMES utf8 */;`) is returned exactly as written (see the format-executable-comment-statement entry).
- Fingerprints that earlier releases produced stay byte-identical: the fingerprinter keeps the old token shapes through `Tokenizer.LegacyLexing(true)`. A nested block comment in PostgreSQL or SQL Server, `@?`, `<#>`, `!~~`, `<<=`, `^=`, `!<`, a quoted MySQL variable, an Oracle quoted bind, a generic `N'..'` literal or a MySQL `--` without a space therefore fingerprint as before, even where the parser now reads them differently. (`ModeLegacy` also parses the statement, so an input the parser newly accepts, or no longer accepts, such as ClickHouse `FROM t qualify`, changes from an error to a value or back.)
- `gosqlx` treats input with no statements (empty, whitespace-only, comment-only or `;`-only) as valid with zero statements instead of returning an E2005 `ErrSyntax` error. This makes the library match the CLI, MCP, WASM, LSP and the C/Python bindings.
  - `Validate` returns nil. `Parse`, `ParseBytes`, `ParseWithContext`, `ParseWithTimeout`, `ParseWithDialect`, `MustParse` and `ParseTree` return an AST with zero statements.
  - `Format` / `FormatWithDialect` return `""` for blank input and the input verbatim (comments, `;`) otherwise. `gosqlx format` follows the same rule: whitespace-only input now formats to an empty file.
  - `Analyze` returns an empty report (no suggestions, score 100, complexity `simple`).
  - Input the tokenizer rejects (for example a lone vertical tab or no-break space) is still an error. A MySQL executable comment (`/*! ... */`) next to a bare `;` counts as a statement. `ParseMultiple`, `ValidateMultiple` and the low-level `parser` package are unchanged and still report E2005.
  - Internal: one implementation (`internal/emptyinput`) now decides "no statements" for the library, CLI, linter, MCP, WASM and the C binding.
- Transpile to Oracle: a `SELECT` without `FROM` now gets `FROM DUAL`, which Oracle before 23ai requires (ORA-00923). The clause is added in the AST, so every `SELECT` of the statement is covered: the top level, each set-operation branch, CTE bodies, derived tables, `INSERT ... SELECT`, and scalar, `IN`, `EXISTS` and `ANY` subqueries. Example: `gosqlx transpile --from postgres --to oracle "SELECT 1 UNION SELECT 2"` gives `SELECT 1 FROM DUAL UNION SELECT 2 FROM DUAL`. Oracle to Oracle, and every other target, are unchanged. 48 golden transpile cells (all Oracle targets) change because of this rule.
- Parse and validate errors (`gosqlx.Parse*`, `Validate*`, `parser.Parse*`, the CLI, MCP, WASM, LSP) point at a more precise place for many invalid inputs, so code or tests that match an error's line and column may need updating. In the parse goldens (the project corpus parsed and validated under each dialect), 181 errors that were reported at `0:0` now carry a position and 180 others report a different position with the same error code, against v1.18:
  - Errors raised while parsing a `CREATE VIEW` query, a `MERGE` source or a token the tokenizer rejects (E2004) carry the position where the input broke instead of `0:0` (see the error-positions entry).
  - Other errors (E2001, E2002, E2011) moved because the parser now accepts more of the statement before failing, for example an implicit alias (`SELECT id name ...`), a BigQuery `"..."` string or a newly supported clause, so the error is reported at the first token it still rejects. The error code and the statement it belongs to are unchanged; only the position, and the token named in the message, differ.
- Query and expression grammar added in this release is accepted only in the dialects whose engine accepts it, so `validate --dialect X` no longer passes SQL that engine rejects and `transpile` fails instead of printing it for that target. Each gate was checked against live PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, Oracle 23ai, ClickHouse and SQLite 3. Snowflake, BigQuery and Redshift had no live engine and their documentation was not checked, so for them the gates in this entry keep v1.18's behaviour: forms v1.18 rejected there stay rejected (`GROUP BY ()`, the `VALUES` subquery and tail forms, the time-zone literal, `COUNT(ALL x)`, ...) until an engine or documentation check confirms support. The gates only narrow forms that v1.18 rejected in a dialect; nothing v1.18 accepted is rejected by them. In MySQL, `x IN (VALUES (1), (2))` and `x = SOME (VALUES (1))` keep v1.18's reading of `VALUES(...)` as a function call; only `VALUES ROW(...)` is read as a subquery there. Oracle keeps the same function-call reading for both and rejects `x = ANY (VALUES (1), (2))`, as v1.18 and Oracle 23ai do. In every dialect, a parenthesised `IN` list that starts with `VALUES(...)` but is not a list of rows (`x IN (VALUES(a), b)`, `x IN (VALUES(a) + 1)`, MySQL's `IF(b IN (VALUES(b), 0), 1, 2)` in `ON DUPLICATE KEY UPDATE`) keeps v1.18's function-call reading.
  - `GROUP BY ()`: PostgreSQL, SQL Server, Oracle, ClickHouse, generic.
  - Several locking clauses (`FOR SHARE OF t1 FOR UPDATE OF t2`): PostgreSQL, MySQL, generic. Qualified `FOR UPDATE OF s.t` / `t.col`: PostgreSQL, MySQL, Oracle, generic.
  - A `VALUES` subquery in `IN`, `ANY`/`ALL`/`SOME` and `EXISTS`, and the `ORDER BY` / `LIMIT` tail of a stand-alone `VALUES`: see the dialect lists in the predicates and select-clause entries.
  - ClickHouse map literals only in `INSERT ... VALUES`; SQL/JSON function clauses only in PostgreSQL, Oracle and generic (MySQL: `JSON_VALUE ... RETURNING <cast type>` and its handlers); `TIMESTAMP WITH TIME ZONE '...'` only in PostgreSQL and generic; `SUBSTRING .. SIMILAR` in PostgreSQL and generic; `TREAT` in PostgreSQL, Oracle and generic; typed `COLUMN_CREATE` / `COLUMN_ADD` and `CYCLE .. RESTRICT` in MariaDB; `PROCEDURE ANALYSE` in MariaDB; `WHERE CURRENT OF` in PostgreSQL, SQL Server, Oracle and generic; `MERGE ... UPDATE SET (a, b) = (...)` in PostgreSQL and generic; `COUNT(ALL x)` in generic, PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite and ClickHouse (not Snowflake, BigQuery or Redshift); a signed argument such as `geography::Point(47.6, -122.3, 4326)` or `x::NUMERIC(10, -2)` only in a SQL Server static member, where `::` follows a type name of one or two parts (`x`, `[MyType]`, `s.T`, `t.x`). Elsewhere a sign or arithmetic in a type parameter list (`CAST(x AS NUMERIC(10, -2))`, `x::NUMERIC(10, -2)` outside SQL Server, and in ClickHouse nested arguments such as `Nullable(Decimal(10, -2))`, `Decimal(10, -(2))` or `Decimal(10, 1+1)`) is rejected in every dialect, as in v1.18; only a ClickHouse Enum value keeps its sign (`Enum8('a' = -1)`).
- `transpile` refuses `GROUP BY ... WITH ROLLUP` for PostgreSQL, SQLite, Oracle and Snowflake targets, `WITH CUBE` for PostgreSQL, SQLite, Oracle, Snowflake, MySQL and MariaDB targets, and ClickHouse `WITH TOTALS` for every other target that has a support table (`*UnsupportedConstructError`). Every parser reads these modifiers, as v1.18 did, so they used to be copied into targets that reject them (Oracle: ORA-03048). The PostgreSQL, SQLite, Oracle, MySQL and MariaDB verdicts were checked against live engines; Snowflake's was not. For PostgreSQL, Oracle, Snowflake, BigQuery and Redshift targets `transpile` now rewrites `WITH ROLLUP` / `WITH CUBE` to `ROLLUP(...)` / `CUBE(...)` instead (#1042), so the refusal remains for SQLite (`WITH ROLLUP` and `WITH CUBE`), MySQL and MariaDB (`WITH CUBE`), a `GROUP BY ALL` with either modifier, and `WITH TOTALS`, now also for BigQuery and Redshift (see the `group-by-grouping-forms` entry); the error says the modifier "is not translated automatically".
- Security scanner findings change (`pkg/sql/security`, `gosqlx analyze` and `lint`, MCP `security_scan`):
  - A bare `WHERE 1=1` or `HAVING 1=1` that is the whole condition is CRITICAL on `UPDATE`/`DELETE` (`DELETE FROM t WHERE 1=1`). On a `SELECT`, a numeric `WHERE 1=1` that is the whole condition or the leading `AND` term (the ORM builder idiom `SELECT ... WHERE 1=1 ORDER BY ...`, `WHERE 1=1 AND status = $1`) is not reported; any other always-true whole condition on a `SELECT` (`WHERE 2=2`, `WHERE 'a'='a'`, `WHERE id=id`, `HAVING 1=1`) is MEDIUM. `x = 1 OR 1=1` stays CRITICAL. AND binds tighter than OR, so `a = 1 OR 1=1 AND b = 2` is not a tautology (`a = 1 AND b = 2 OR 1=1` is).
  - `UNION [ALL] SELECT` is reported only with an injection fingerprint: NULL padding, a system catalog (`information_schema`, `pg_catalog`, `sqlite_master`, `system.*`, `sys.*`), server metadata (`@@version`, `version()`, `current_user`), a column-count probe (`UNION SELECT 1,2,3`) or a credential column (`password`). `SELECT a FROM t UNION SELECT b FROM u` is clean. Previously every `UNION SELECT` was HIGH.
  - A comment is reported when it truncates a statement mid-clause or follows a string quote with no space (`WHERE id = '1'--`), not when it ends a complete statement. `SELECT * FROM users WHERE id = 1 --` and `...; DROP TABLE users;--` no longer add a COMMENT_BYPASS finding (the DROP is still STACKED_QUERY).
  - `WHERE NOT (1=1)` is no longer a tautology. `1=1` inside a `CASE WHEN`, `START WITH`, `CONNECT BY`, `MERGE ... WHEN` condition or `IF` is no longer reported; `QUALIFY`, `PREWHERE`, `FILTER (WHERE ...)` and `ON CONFLICT ... WHERE` follow `WHERE`.
  - `;` followed by a statement inside a `BEGIN ... END` block or a procedure or trigger body is not STACKED_QUERY. The same statements outside a block are. An additional top-level statement is reported as CRITICAL STACKED_QUERY only when it is one of `DROP`, `DELETE`, `TRUNCATE`, `UPDATE`, `INSERT`, `ALTER`, `EXEC`, `EXECUTE`, `COPY`, `SYSTEM`, `UNLOAD`, `EXPORT`, `ATTACH`, `PRAGMA`, `GRANT`, `REVOKE`, `REPLACE`, `MERGE`, `CALL`, `LOAD`, `VACUUM`, `WAITFOR`, `SHUTDOWN`, `KILL`, `SET ROLE`, `CREATE ROLE`/`USER`/`LOGIN`, `WITH ... DELETE/UPDATE/INSERT`, a `SELECT` of `system$...` or `INTO OUTFILE`, and an anonymous `BEGIN ... DROP ...` block (also when the `BEGIN` has no `END`) that follows a plain query. Other statements (`SELECT * FROM users`, `CREATE TABLE`, `SET`, `DO $$ ... $$`) are not reported, so a benign multi-statement script has no finding. A SQL*Plus `/` on a line of its own ends a statement.
  - A closed block comment glued to a string (`WHERE name = 'admin'/* AND pw='x'*/`) is MEDIUM COMMENT_BYPASS again.
  - Constant folding now covers `NULL IS NULL`, `1 IS NOT NULL`, `-1 < 0`, `(1)=(1)`, `1+1=2` and `2*3=6` in both `ScanSQL` and `Scan`. `NOT FALSE` and a bare string as a condition are not folded.
  - `information_schema` inside a string literal is not a finding. ClickHouse table functions `url`, `s3`, `remote`, `mysql`, `postgresql` and the like are CRITICAL only when the first argument is not a string literal; `file(...)`, `sqlite(...)` and `executable(...)` stay CRITICAL with a literal.
  - Tautology findings are one per OR connector instead of one per side, so `1=1 OR 1=1` is one CRITICAL finding.
  - `Scan` (the AST path) now reports STACKED_QUERY for a tree with more than one statement, with the same rules as `ScanSQL`. A script file with several statements is therefore reported by `gosqlx lint --security` and `gosqlx analyze --security` for the same dangerous statements as before.
  - `Finding.Line` and `Finding.Column` are always set (1-based). `ScanSQL` positions are in the input text; `Scan` positions are those of the AST node, or of the statement when the node has none.
- The ClickHouse tokenizer now reads `X'4D'` and `b'101'` as one hex or bit string token (`TokenTypeHexStringLiteral`, `TokenTypeByteStringLiteral`), as the MySQL, PostgreSQL and SQLite tokenizers do, instead of an identifier followed by a string. The `tokens` golden changes for the four corpus statements that contain them, and `@X'ab'` now lexes as the parameter `@ab` there, as in those dialects.
- `Transpile` and `gosqlx transpile` now translate a construct correctly or fail with a clear error for every construct in their tables, and for any output the target dialect's parser rejects. Errors are `*transpiler.UnsupportedConstructError` (use `errors.As`) and the CLI exits 1. Coverage stays best-effort: a function that no table lists passes through unchecked (`docs/CLI_GUIDE.md` lists the known limits).
  - Translated instead of passed through: MySQL, MariaDB and BigQuery double-quoted strings in every value position, including function arguments, `CALL`, `DEFAULT` and `RETURNING` (`WHERE name = "Bob"` to PostgreSQL was read as a column `Bob`; it is now `'Bob'`; the same applies when source and target are both MySQL, where `a = "b"` used to be written back as `a = b`; names in name positions such as `SET "a" = 1`, `USING ("a")` and column lists stay names); SQL Server string `+` (`'a' + 'b'` to MySQL added numbers; it is now `'a' || 'b'`, or `CONCAT('a', 'b')` for MySQL and MariaDB; a chain is a concatenation when it holds a string literal, a `CAST` or `CONVERT` to a character type, or a string function such as `UPPER`; `a + b` over two columns stays an addition because the types are unknown); SQL Server `ISNULL(a, b)` becomes `COALESCE(a, b)`; Oracle `NVL(a, b)` becomes `COALESCE(a, b)` (unchanged for Snowflake and MariaDB); PostgreSQL `ARRAY[1, 2]` becomes `[1, 2]` for ClickHouse and Snowflake; Oracle `SYSDATE` and SQL Server `GETDATE()` become `CURRENT_TIMESTAMP` (but stay an error as an operand of `+` or `-`, because `SYSDATE - 1` is one day in Oracle: `SELECT SYSDATE - 1` and `SELECT GETDATE() + 1` now fail instead of emitting `NOW() + 1`); Oracle `FROM DUAL` is dropped for targets that allow `SELECT` without `FROM` (`SELECT 1 FROM dual` to PostgreSQL is `SELECT 1`; MySQL and MariaDB keep it; `FROM dual d` or a join with `dual` is an error). `||` to SQL Server is `+` with `CAST(... AS NVARCHAR(MAX))` on non-literal operands (the `transpile-rewrites` rule), so NULL still gives NULL.
  - Newly an error as well: a bare double-quoted `ORDER BY "x"` or `GROUP BY "x"` key from MySQL, MariaDB or BigQuery to a target that is not MySQL or MariaDB (MySQL reads a constant, other targets would read a column); T-SQL string `+` with a non-literal operand to Oracle (`||` treats NULL as empty; `'a' + 'b'` still works); `SYSDATE` or `GETDATE()` anywhere below a `+` or `-` or inside `TRUNC`/`ROUND` (`SELECT TRUNC(SYSDATE) - 1 FROM dual` to PostgreSQL was emitted with a `TRUNC` PostgreSQL does not have for timestamps); `INTERVAL` for SQLite, Oracle (except `INTERVAL '3' MONTH`) and SQL Server; MySQL and MariaDB `DATE_FORMAT`, `STR_TO_DATE`, `GROUP_CONCAT` (SQLite keeps it), `UNIX_TIMESTAMP`, `FROM_UNIXTIME`, `DATE_ADD`, `DATE_SUB`, `ADDDATE`, `SUBDATE`, two-argument `DATEDIFF`, `FIND_IN_SET`, `LAST_INSERT_ID`; PostgreSQL `DATE_TRUNC`, `STRING_AGG`, `GENERATE_SERIES`, `ARRAY_AGG`, `TO_CHAR`, `AGE`; Oracle `MONTHS_BETWEEN`, `ADD_MONTHS`, `NEXT_DAY`, `LAST_DAY`, `LISTAGG`; SQL Server `CONVERT`; each only for targets without a same-named function. Of the 26,991 golden transpile cells, 298 change against the previous revision: 294 now error (all `INTERVAL`, function or date cases above) and 4 are the MySQL same-dialect string fix.
  - Now an error unless the target has the construct: ClickHouse `FINAL`, `PREWHERE`, `SAMPLE`, `LIMIT .. BY`, `ARRAY JOIN`, `SETTINGS`, `FORMAT`, `WITH FILL` (`SELECT user_id FROM events FINAL` to PostgreSQL turned `FINAL` into a table alias); MySQL and MariaDB `ON DUPLICATE KEY UPDATE`, `REPLACE`, `INSERT IGNORE`, `UPDATE`/`DELETE` with `ORDER BY` or `LIMIT`, `ENGINE=` and other table options, `UNSIGNED`, `FOR SYSTEM_TIME`; `RETURNING` (not for PostgreSQL, SQLite, MariaDB; Oracle needs `INTO`), `ON CONFLICT` (kept for PostgreSQL and SQLite), `DISTINCT ON` (kept for PostgreSQL), `FOR UPDATE` and `FOR SHARE` (kept for PostgreSQL, MySQL, MariaDB and Oracle; refused for SQL Server, SQLite, Snowflake and ClickHouse), `ARRAY[...]` (kept for PostgreSQL, rewritten to `[...]` for ClickHouse and Snowflake); Snowflake `DIV0`, `DIV0NULL`, `TRY_TO_*`, `DATEADD` and three-argument `DATEDIFF` (both accepted by SQL Server), `PARSE_JSON`, `OBJECT_CONSTRUCT`, `QUALIFY`; Oracle `seq.NEXTVAL`; ClickHouse `ENGINE=`; sequence DDL for MySQL, SQLite and ClickHouse; Oracle `ROWNUM`, `(+)`, `CONNECT BY`, `DECODE`, `NVL2`, `:name` bind variables; SQL Server table hints, `OPTION (...)`, `OUTPUT`, `DATEADD`, `DATEDIFF`, `CHARINDEX`, `LEN` and similar T-SQL functions for dialects without them.
  - The rendered SQL is re-parsed with the target dialect's parser. Output it rejects is an error that quotes the rejected text and its position in the output, for example `SELECT a FROM t WHERE n ILIKE 'x'` to SQL Server, `DELETE o FROM orders o JOIN ...` to PostgreSQL, or `SHOW TABLES` to Oracle. Transpiling to the same dialect is unchanged.
  - Cost of the checks: the target re-parse and the construct walk make `Transpile` slower by design (correctness over speed). Median of 6 runs, this branch against the `transpile-rewrites` branch it builds on (so the figures isolate this work): `BenchmarkTranspile` 2.04 us to 5.2 us (45 to 67 allocs), `SelectOps/mysql2pg` 25.2 us to 58.8 us (165 to 333 allocs), `SelectOps/pg2mysql` 30.1 us to 54.3 us (172 to 287 allocs), roughly 2x. The total cost against v1.18 is in the transpile-overhead performance entry.
- Transpile: constructs that a live engine reads with the source's meaning are no longer refused. Each was compared on the target engine against the source engine on the same data.
  - `QUALIFY` to ClickHouse (from Snowflake). It stays an error for Oracle, because the supported Oracle target is 19c and `QUALIFY` needs 23ai. It also stays an error for MySQL and the other targets.
  - `DISTINCT ON` to ClickHouse (from PostgreSQL). ClickHouse sorts first, then keeps the first row of each group, as PostgreSQL does.
  - ClickHouse `ENGINE = Memory` to MySQL and MariaDB, when it is the only table option and no `ORDER BY`, `PARTITION BY`, `TTL` or `SETTINGS` clause follows. Example: `CREATE TEMPORARY TABLE tmp ENGINE = Memory AS SELECT 1 AS a`.
  - MySQL and MariaDB `TINYINT`, `SMALLINT`, `INT`, `INTEGER` and `BIGINT` columns with `UNSIGNED` or `SIGNED` to ClickHouse, which maps them to integers of the same range. These stay errors: `ZEROFILL`; `MEDIUMINT UNSIGNED`, because ClickHouse widens it to 32 bits; `UNSIGNED` on `DECIMAL` or `FLOAT`; and `CAST(x AS UNSIGNED)`, because MySQL rounds 3.7 to 4 and ClickHouse truncates it to 3.
  - MySQL and MariaDB `DATE_FORMAT(d, '...')` to ClickHouse, when the format is a string literal that uses only `%Y %y %m %d %e %H %h %i %s %S %M %W %a %b %p %j %T %w %%`. Other specifiers (`%c %k %l %D %U %u %r %f` ...) and non-literal formats stay errors.
  - PostgreSQL `STRING_AGG(x, 'sep')` to ClickHouse, when the separator is a string literal and the call has no `ORDER BY` and no `OVER`.
  - These stay errors for ClickHouse because the engine disagrees with the source:
    - `GROUP_CONCAT`: the default separator is empty, not `,`.
    - `DATE_TRUNC`: it returns `Date` for week, month, quarter and year.
    - `ARRAY_AGG`: it drops NULLs.
    - `STR_TO_DATE`: it always returns `DateTime`.
    - `AGE`: it takes a different signature.
    - `INTO OUTFILE`: ClickHouse writes the file on the client, and the server protocol rejects it.
    - Snowflake `TIMESTAMPDIFF`: no engine was available to compare against.
- Transpile now fails with `*transpiler.UnsupportedConstructError` in these cases, instead of emitting SQL the target rejects:
  - A procedural unit kept as written goes to a different dialect family. This covers `CREATE [OR REPLACE] PROCEDURE`, `FUNCTION`, `PACKAGE [BODY]`, `TRIGGER` and `TYPE`, Oracle `BEGIN`/`DECLARE` blocks, T-SQL `DECLARE` and PostgreSQL `DO`. MySQL and MariaDB count as one family. The generic dialect is a family of its own.
    - Example: a MySQL `CREATE TRIGGER ... SET NEW.x = NOW()` sent to PostgreSQL used to come out unchanged. A routine sent to Oracle also gained the `;` of the PL/SQL terminator rule. The 12 golden rows that `;` changed now refuse.
    - Same-dialect and MySQL to MariaDB output is unchanged.
  - `SELECT ... INTO new_table` (SQL Server, PostgreSQL) to Oracle. Oracle reports ORA-00905; use `CREATE TABLE ... AS SELECT`.
- Transpile and formatting keep the alias of the table that `MATCH_RECOGNIZE` reads. `FROM t AS x MATCH_RECOGNIZE (...) AS mr` used to lose `x`. It now comes out as `FROM t x MATCH_RECOGNIZE (...) mr` for Oracle (without `AS`, which Oracle rejects; checked on Oracle 23ai) and as `t x MATCH_RECOGNIZE (...) AS mr` elsewhere. The parser stores the alias in the new `ast.MatchRecognizeClause.SourceAlias` field, as `PIVOT` already does.
- Transpile: PostgreSQL `<=>` (the pgvector cosine-distance operator) now returns an error for every other target. MySQL, MariaDB and ClickHouse read `<=>` as NULL-safe equality, so `ORDER BY embedding <=> '[...]'` to MySQL used to be emitted with a different meaning; ClickHouse now parses `<=>`, which would have let it through there too. MySQL and MariaDB `<=>` between those dialects and ClickHouse is unchanged.
- Transpile: `ALTER SYSTEM` (kept as written) is refused for any target other than the source dialect. Its parameters and clauses are engine-specific (`ALTER SYSTEM SET open_cursors = 500 SCOPE = BOTH` from Oracle to PostgreSQL used to fail only by accident and would otherwise be emitted unchanged).
- Every transpile refusal is a `*transpiler.UnsupportedConstructError` (use `errors.As`), with `Target` set to the actual target dialect; refusals from rewrite rules keep their sentence in the new `Reason` field and the rule error in `Cause`. Messages name the real target (`mariadb`, not "MySQL or MariaDB" or "a target without ILIKE").
- `INTO OUTFILE` / `INTO DUMPFILE` is refused outside the MySQL family (ClickHouse writes the file on the client with a FORMAT; before, MySQL to ClickHouse passed it through unchanged). PostgreSQL `FROM t *` and SQL Server `FOR PATH` are refused for other targets with a named construct instead of a target-parser error.
- `transpile` from SQLite refuses a `:name` bind parameter for every target except Oracle, BigQuery (as `@name`) and SQLite itself, as it already did for an Oracle `:name` bind variable, instead of copying it into SQL the target rejects or reads differently: `gosqlx transpile --from sqlite --to postgres "SELECT * FROM t WHERE a = :name"` now fails with `SQLite parameter :name is not supported in postgresql: postgresql binds only positional $n parameters (line 1, column 27)`. An Oracle `:name` fails the same way for targets that cannot bind it by name; it becomes `@name` for BigQuery and stays `:name` for SQLite. Rename the parameters for the target's driver before transpiling.
  - Every other bind parameter and engine variable form follows the matrix of #1043 (see its own entry and the CLI guide).
- Transpile output changes for inputs that previously passed through unchanged or were rewritten incompletely. Each change makes the output valid for the target:
  - `ILIKE` nested inside another expression (a JOIN condition, a subquery, an operand of another `ILIKE`) is now rewritten too; the old PostgreSQL-to-MySQL rule stopped at the first `ILIKE` on a path.
  - Auto-increment, typed-literal, `FETCH`, `VALUES`, boolean and `||` constructs are rewritten for the targets listed in the "added" entry above instead of being emitted as written (for example `--to sqlite` of a MySQL `AUTO_INCREMENT` column now gives `INTEGER PRIMARY KEY AUTOINCREMENT` or a rowid alias, not an `AUTO_INCREMENT` keyword SQLite rejects).
  - The following inputs now return a rewrite error instead of SQL the target rejects or reads differently: `INSERT OR REPLACE` / `OR FAIL` / `OR ROLLBACK` (any target), `INSERT OR IGNORE` for targets other than MySQL, MariaDB and PostgreSQL, `START TRANSACTION` with modifiers to SQL Server or SQLite, `IDENTITY(seed, increment)` other than `(1,1)` to every target but SQL Server, and, for SQL Server and Oracle targets, `x IS [NOT] TRUE` / `FALSE`.
  - MariaDB as a source or target now applies the MySQL rewrites (previously none).
  - Four more inputs return a rewrite error instead of SQL the target rejects or reads differently: a MySQL / MariaDB `||` (logical OR) to SQL Server unless it joins comparisons in a `WHERE`, `HAVING`, `ON` or `CASE WHEN` condition (`SELECT a || b` has no T-SQL spelling; `WHERE a = 1 || b = 2` becomes `OR`); `||` with an `ARRAY[...]` or `::jsonb` / `::json` / `[]` cast operand to SQL Server and MySQL / MariaDB (it appends or merges there, which `+` and `CONCAT()` cannot); `ILIKE ANY (...)` / `ILIKE ALL (...)` to a target without `ILIKE`; and, from a source other than MySQL / MariaDB, a `VALUES` list inside `IN (...)` to MySQL / MariaDB, which those targets would read as a call of the `VALUES()` function.
- `gosqlx analyze` looks inside SQL Server `BEGIN...END` and `BEGIN TRY...END CATCH` blocks and treats the statements in them like top-level statements, so issues, scores, grades and complexity metrics can change for inputs that contain blocks (#861). Before, a block was one opaque statement and its contents were never examined. For example, `BEGIN UPDATE t SET a = 1 END` now reports the UPDATE-without-WHERE finding, lowering the scores, and `BEGIN TRY UPDATE a SET x=1 UPDATE b SET y=2 END TRY BEGIN CATCH SELECT ERROR_MESSAGE() END CATCH` now reports that finding for both UPDATE statements, so its grade drops from A. Complexity metrics, such as nesting depth, now count the statements inside blocks.
- Statements inside SQL Server `BEGIN...END` and TRY...CATCH blocks are formatted and transpiled exactly like top-level statements (#861). In particular a bare `JOIN` is written `INNER JOIN` inside a block, as it already was outside one: `BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END` formats with `INNER JOIN`. The formatted text is equivalent SQL; only the spelling of such clauses changes.
- `gosqlx validate` no longer says a plain "Valid SQL" for procedural code whose body GoSQLX keeps as verbatim text (T-SQL blocks and unparsed statements inside them, `CREATE PROC` / `CREATE|ALTER PROCEDURE|FUNCTION|TRIGGER`, MySQL/MariaDB routines and triggers, PL/SQL blocks and packages). The exit code stays 0, but the message becomes `Valid SQL (N statement(s) contain procedural code that was not fully checked: lines a, b)`.
  - Example: `CREATE PROCEDURE p() BEGIN SELEC 1; END` with `--dialect mysql` still validates, now with the note.
  - JSON output gains `unchecked_statements` (`count` and `statements[]` with `file`, `line`, `column`, `kind`); SARIF gains note-level results with rule `sql-unchecked-procedural-code`.
  - MCP `validate_sql` and the WASM playground `validate` return the same information as `unchecked_statements` (`count` and `statements[]` with `line`, `column`, `kind`) next to `valid: true`. The count is 0 for ordinary SQL.
  - `kind` is a keyword-derived statement kind (`BEGIN`, `CREATE PROCEDURE`, `WAITFOR`, ...) or `unknown` when the text does not start with a known keyword, for example the misspelt `SELEC` in `BEGIN TRY SELEC 1 END TRY BEGIN CATCH END CATCH`; it is never the first word of the invalid text.
  - Input with no statements (empty, whitespace-only, comment-only or lone-`;`) now succeeds with zero statements on `validate`, `parse`, `analyze`, `lint` and `format`. What changed per command: `validate`, `format` and `lint` already accepted empty, whitespace-only and comment-only files, but a lone-`;` file or stdin (`printf ';' | gosqlx validate`) failed with E2005 "incomplete SQL statement" and now succeeds; `parse` and `analyze` previously rejected all such files and stdin ("file is empty", "no SQL statements found" or "input does not appear to be valid SQL or a file path") and now succeed. Zero-byte stdin and inline input are covered by the surface-consistency entry.
  - Scope of the empty-input change: the CLI (`validate`, `parse`, `format`, `analyze`, `lint`; files and non-empty stdin), the library (`gosqlx.Validate`, `Parse*`, `Format`, `Analyze`; see the no-statements entry), MCP `validate_sql` and the WASM `validate` all accept such input with zero statements. The low-level `parser` package (`parser.Validate`, `parser.ValidateWithDialect`) and `gosqlx.ParseMultiple` / `ValidateMultiple` still report E2005. A MySQL/MariaDB executable comment (`/*! ... */`, `/*M! ... */`) next to bare `;` is not treated as empty on any surface, because the tokenizer skips the comment but the server runs it: `/*!40101 SELEC garbage ((( */;` still fails as before.
  - Unchecked columns in JSON and SARIF are relative to the file even when a statement starts mid-line.
- A comma after the last `VALUES` row is now a syntax error (E2002, reported at the comma) in every dialect except ClickHouse: `INSERT INTO t (a) VALUES (1),;` and `INSERT INTO t (a) VALUES (1),` were accepted and `format` silently dropped the comma. It was checked against live MySQL 8.4, MariaDB 11, PostgreSQL 17 and SQLite 3.54, which reject it, and a comma followed by anything that is not another row (`ON DUPLICATE KEY UPDATE`, `RETURNING`, end of input) is rejected the same way. SQL Server, Oracle and Snowflake were not run against a live engine; their documented grammar has no trailing comma either. ClickHouse accepts `VALUES (1),` (verified on a live server, which inserts the row), so it still parses there and `format` drops the comma. Multi-row inserts without a dangling comma are unchanged.
- In the Oracle dialect a word after the `INSERT INTO` table name is now read as a table alias (`INSERT INTO t x (a) VALUES (1)`). Input that is still invalid, such as `INSERT INTO FUNCTION s3(...)` or `INSERT INTO t SAMPLE (1) VALUES (1)`, still fails to parse, but the error now points past the word (it was taken as the alias) and its message changes.
- Transpile now fails with `*transpiler.UnsupportedConstructError` for these forms where the target engine rejects them (#1041). v1.18.2 printed them unchanged (or, for MariaDB `NO MINVALUE`, dropped the option). The parsers still accept them under every dialect, so `validate` and `parse` are unchanged. Each target was checked on PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, Oracle 23ai, ClickHouse and SQLite 3.54. Snowflake, BigQuery, Redshift and generic targets are not checked and still get the form (#1044).
  - Sequence options whose spelling differs: `NO MINVALUE` and `NO MAXVALUE` to Oracle (ORA-03049; Oracle writes `NOMINVALUE`); `NO CYCLE` to Oracle and MariaDB (they write `NOCYCLE`); `NO CACHE` to Oracle, MariaDB and PostgreSQL; and the one-word `NOMINVALUE`, `NOMAXVALUE`, `NOCYCLE` and `NOCACHE` to PostgreSQL and SQL Server. This covers `CREATE` and `ALTER SEQUENCE`; MariaDB output always uses `NOCYCLE` and `NOCACHE`. The other spelling is not written for you.
  - `CREATE BITMAP INDEX` outside Oracle; `CREATE FULLTEXT INDEX` and `CREATE SPATIAL INDEX` outside MySQL and MariaDB; `CREATE [NON]CLUSTERED INDEX` outside SQL Server.
  - Index options `COMMENT 'x'` (kept for MySQL, MariaDB), `INVISIBLE` (MySQL, Oracle; written as `IGNORED` for MariaDB), `VISIBLE` (MySQL, MariaDB, Oracle) and `LOCAL` (Oracle).
  - Oracle table options `COMPRESS` and `NOCOMPRESS` outside Oracle.
  - View `WITH CHECK OPTION` to SQLite and ClickHouse; `WITH LOCAL CHECK OPTION` and `WITH CASCADED CHECK OPTION` also to Oracle and SQL Server.
  - `x IN (VALUES (1), (2))` to Oracle (ORA-63813) and SQL Server. Both accept `x IN (SELECT v FROM (VALUES (1), (2)) AS x (v))`.
  - `GROUP BY ALL` to Oracle, which has it only from 23ai; the supported Oracle target is 19c, as for `QUALIFY`. It is kept for Snowflake and ClickHouse. To PostgreSQL, MySQL, MariaDB, SQL Server and SQLite it already failed the target re-parse before this release (v1.18.2 printed it), and the error now names `GROUP BY ALL`. Not checked on a live 19c engine. The Oracle parser still accepts it, and Oracle to Oracle is printed unchanged.
  - Of the golden transpile cells, 24 change: 36 statements that used to be printed now fail, and 2 failures name the index kind instead of the re-parse error. For `GROUP BY ALL` 12 more cells change: 2 statements to Oracle now fail, and 10 failures name the construct instead of the re-parse error.
- The CLI, MCP server, WASM playground and Python binding now agree on empty input and on what counts as unchecked code (#1051).
  - `gosqlx validate ';'` (and other inline input with no statements, such as `/* c */ ;`) is valid, as it already was from a file or stdin. Inline SQL now goes through the same checks as a file, so `validate.strict_mode` in `.gosqlx.yml` also applies to it. Invalid inline SQL is still reported as `❌ Invalid SQL: <error>`; a lexical error now carries the tokenizer's code, as for a file (`E1002 ... unterminated string literal` instead of `E2004 ... tokenization error: E1002 ...`).
  - `gosqlx analyze` reads stdin as written instead of trimming it, and `parse` and `analyze` no longer trim inline SQL, so error positions count leading blank lines and indentation, as in `validate`, `format` and `lint`: `printf '\n\n  SELECT FROM WHERE' | gosqlx analyze` reports `line 3, column 10` (it said `line 1, column 8`).
  - Oracle `WITH FUNCTION` / `WITH PROCEDURE` declarations are not parsed, so `validate` now reports them as procedural code that was not fully checked (kind `WITH FUNCTION` or `WITH PROCEDURE`, at the `WITH` keyword) and `validate --strict` fails on them. `AST.UncheckedStatements`, MCP `validate_sql` and WASM `validate` report the same entry.
  - `gosqlx lint` keeps the documented rule set L001-L010; the library's `gosqlx.Lint` keeps L001-L030. No change.
  - The MCP tools accept `sql: ""` and return the library's result for empty input (for example `valid: true` with `statement_count: 0`, `formatted_sql: ""`) instead of the `parameter 'sql' is required and must not be empty` error. A missing or null `sql` is still an error, now worded `parameter 'sql' is required`.
  - Zero-byte stdin and an empty or blank inline argument (`gosqlx validate ""`, `gosqlx format "  "`) are empty input, like an empty file. They used to fail with `stdin is empty`, `empty input provided` or a file error. `validate`, `parse`, `analyze`, `lint` and `format` now succeed, `validate` prints `✅ Valid SQL`, and `format` and `highlight` print nothing for empty input (an empty file no longer fails `highlight` either). `optimize` still reports `no SQL statements found` from every source (for `transpile` see `transpile-empty-input`).
  - The LSP server already reported no diagnostics for an empty, blank, comment-only or lone-`;` document and formats blank text to `""`; it is unchanged.
  - `pygosqlx.format('   ')` returns `''`, as WASM and MCP do, instead of echoing the input. The C binding's format result always includes `"formatted"` (`""` for blank input and on errors). `gosqlx format` of blank input writes nothing instead of an empty line.
- Formatter output changes for #1049:
  - Typed statements get the canonical layout and opaque text keeps its source layout. Procedure, function, trigger and block bodies kept as written (opaque) keep their source line breaks and indentation instead of printing on one line; typed SQL Server `BEGIN ... END` and `TRY/CATCH` blocks print one statement per line. `--compact` and `Compact: true` output is unchanged.
  - With the SQL Server dialect a `MERGE` ends with `;` even as the last statement, before `GO`, and with `AddSemicolon` off. So does an `IF`, `WHILE` or `CREATE PROCEDURE` kept as written whose text ends with a `MERGE`.
  - In every other dialect, `generic` included, a `MERGE` that ends output holding more than one statement keeps its `;` too, so the script also runs on SQL Server. A single `MERGE` is unchanged there (Oracle drivers reject a trailing `;`), and a `MERGE` before an Oracle `/` line gets none.
  - With the MySQL and MariaDB dialects a statement that holds an executable comment is returned exactly as written (original case, spacing and quoting), where it used to be reformatted around the comment or refused. Comments between such a statement and its `;` stay with it. Other dialects are unchanged: there `/*! ... */` is an ordinary comment.
  - New API: `formatter.FormatASTSource`, the `CommentLayout.VerbatimLines` and `CommentLayout.Source` fields, and `ast.TSQLNested`.
- `format` and `SQL()` write the SQL as it was written instead of a canonical spelling, so formatting keeps the fingerprint (see Fixed). Examples: `x::int` stays `x::int` (was `CAST(x AS int)`), MySQL `LIMIT 5, 10` and PostgreSQL `OFFSET 10 LIMIT 5` keep their order, `DISTINCTROW` and Oracle `SELECT UNIQUE` stay, `a ISNULL`, `a NOTNULL` and MySQL `&&` stay, string aliases (`AS 'total'`) keep their quotes, adjacent string literals (`'a' 'b'`) stay apart, `DELETE t`, `REPLACE t`, `INSERT INTO t () VALUES ()`, `t (NOLOCK)`, ClickHouse `LEFT SEMI JOIN`, `LIMIT 1, 2 BY x` and bare `CHECK a > 0`, Oracle `CONNECT BY ... START WITH`, MariaDB `START = 5`, PostgreSQL `days := 7`, Snowflake `FLATTEN(input => x)` names without quotes, `VALUES LESS THAN MAXVALUE`, an `AS` before a table or `MERGE` alias that the tokenizer reads as a keyword (`AS target`) or, in MySQL and MariaDB, a double-quoted name (`AS "x"`), and constraints and `ON UPDATE`/`ON DELETE` stay in source order. An `AS` before any other table or `MERGE` alias is still dropped (`FROM t AS x` gives `FROM t x`).
  - Parentheses around a whole query stay: `(SELECT a FROM t UNION SELECT b FROM u) ORDER BY 1`, `SELECT a FROM t UNION (SELECT a FROM u)`, `(SELECT 1)`, `FROM ((SELECT 1)) t`, `(a JOIN b ON ...) JOIN c`, `WITH c AS (...) (SELECT ...)` and `INSERT INTO t (SELECT ...)` were written without them.
  - Names, function names and other words that are not keywords keep their source case with either keyword case.
  - A double-quoted token is written the way the parser read it in the dialect. In MySQL, MariaDB and SQLite the parser reads `"x"` as a quoted name and it keeps its double quotes (they were dropped for table names, aliases and column definitions, as in `FROM "t"` and `CREATE TABLE "t" ("a" INT)`). In BigQuery `"x"` is a string and stays a string (`'x'`).
  - A statement the source followed by another without `;` (T-SQL scripts, statements before a `GO` line) gets no `;`, also with `AddSemicolon`; only the last statement is terminated. A `;` there can change the meaning: SQL Server reads `ROLLBACK TRANSACTION` followed by `THROW` as a rollback of a transaction named `THROW`. The same holds inside T-SQL `BEGIN ... END` and `TRY`/`CATCH` bodies. A SQL Server `MERGE` followed by another statement, or by the `END` of a plain `BEGIN ... END` or `TRY`/`CATCH` block, is the exception: it gets a `;`, because SQL Server rejects a `MERGE` without one (error 10713). Bodies kept as written (`IF`/`WHILE` bodies, procedures) are unchanged, and a `MERGE` that ends the script still gets no `;` unless `AddSemicolon` is set, as before.
  - Rendering for another dialect (`transpile`, or `FormatAST` with a `Dialect` the tree was not parsed in) still writes the standard forms, and the target still decides which names are quoted. `ast.FormatOptions.SourceDialect` names the dialect a tree was parsed in.
  - The AST records these spellings in new fields, and the CLI, MCP and WASM `parse` JSON includes the ones that are set: `CastExpression.DoubleColon`, `SelectExtras.LimitComma`/`OffsetFirst`/`DistinctWord`/`Parens`/`OuterParens`/`WithBeforeParens`, `SetOperation.Parens`/`OuterParens`/`WithBeforeParens`, `QueryTail.LimitComma`/`OffsetFirst`, `LimitByClause.Comma`, `AliasedExpression.AliasLiteral`/`AliasBare`, `BinaryExpression.AmpAnd`/`PostfixNull`/`NotInline`, `NamedArgument.ColonEquals`/`Bare`, `TableReference.AliasAS`, `JoinClause.StrictnessAfter`/`CloseParens`, `MergeStatement.TargetAliasAS`/`SourceAliasAS`, `DeleteStatement.NoFrom`, `InsertStatement.EmptyColumnList`, `ReplaceStatement.NoInto`/`TableNameQuote`, `TableConstraint.BeforeColumn`/`CheckBare`, `ColumnConstraint.ExprBare`, `ReferenceDefinition.UpdateFirst`, `PartitionDefinition.LessThanBare`, `SequenceOptions.Forms`, `TableModifiers.HintsNoWith`/`ValuesBare`, `ConnectByClause.StartWithAfter`, `LiteralExtras.Pieces`, `TypedLiteral.RawBackslash`, `VariantPathSegment.Colon`, `BlockStatement.Unterminated`, `TryCatchStatement.TryUnterminated`/`CatchUnterminated` and `CreateTriggerStatement.BodyUnterminated`. The statements of the script itself are read with `AST.IsUnterminated(i)` and `AST.UnterminatedMarks()` (JSON key `Unterminated` on the AST), and `SelectExtras.DistinctWord` is an `ast.DistinctSynonym` that encodes as its keyword (`"DISTINCTROW"`, `"UNIQUE"`); these keep the parser's pooled nodes at their previous sizes. `ast.ClearSourceSpellings` switches a tree back to the standard forms.
  - Stored legacy fingerprints (`fingerprint.ModeLegacy`) and default fingerprints are unchanged. Parse acceptance is unchanged.
- ClickHouse: `SELECT t.* LIKE 'ab%' FROM t` now reads `LIKE 'ab%'` as a column matcher on `t.*`, as ClickHouse does, instead of a comparison `t.* LIKE 'ab%'`. Other dialects are unchanged.
- MySQL and MariaDB: an introducer followed by adjacent strings (`_binary 'a' 'b'`) is now one literal `'ab'` with the introducer, instead of the introduced `'a'` followed by `'b'`.
- Generic dialect: a column without a type written `b AS (expr)` is now a virtual column, as in Oracle, and `DEFAULT ON NULL` is accepted.
- MariaDB: `SplitStatements` keeps a top-level `DECLARE ...; BEGIN ... END` (and a trigger body that starts with `DECLARE`) as one statement. A `DECLARE` with no `BEGIN ... END` after it still ends at its semicolon. `BEGIN TRANSACTION` and `BEGIN TRY` are still errors, now reported at `BEGIN`.
- BigQuery: a dashed object path is written back with the first part delimited (`my-project.d.t` formats as `` `my-project`.d.t ``), which BigQuery reads as the same name.
- Transpiling MySQL or MariaDB `TIME_FORMAT(...)` to any other dialect now fails with an error naming it, as `DATE_FORMAT` does. It used to be passed through unchanged, and no target has a function by that name. MySQL to MariaDB and back still keeps it.
- A label before a top-level block parses only where the engine accepts it: Oracle (`<<outer>> BEGIN`) and BigQuery (`lbl: BEGIN`, `lbl: LOOP`). MariaDB still rejects it, as the server does.
- Transpiling the new procedural units to another dialect is refused with an error that names them: BigQuery and MariaDB `IF`, `WHILE`, `LOOP`, `REPEAT`, `FOR`, `CASE`, BigQuery `RAISE` and `RETURN`, MariaDB `sql_mode=ORACLE` routines and packages, and Oracle labelled blocks. MariaDB compound statements are refused to MySQL too, which has none at the top level. SQL Server `IF`, `WHILE` and `RETURN` to another dialect are now refused by name instead of failing the output check.
- Transpiling BigQuery `OPTIONS (...)`, `PARTITION BY expression`, `CLUSTER BY` and `ARRAY<>` / `STRUCT<>` column types to another dialect is refused with an error that names them.
- BigQuery: `SplitStatements` now reads backtick names, `#` comments and backslash escapes in double-quoted strings, as the parser does, so a `;` inside them no longer splits.
- `transpile` refuses the grouping forms the target engine rejects (`*UnsupportedConstructError`) instead of copying them, although the target dialect's parser reads them (#1042). Each refusal was checked on the live engine (SQLite 3.54, MySQL 8.4, MariaDB 11, ClickHouse, Oracle 23ai, SQL Server); Snowflake, BigQuery and Redshift follow their documentation. v1.18.2 printed these forms.
  - `ROLLUP(...)`, `CUBE(...)`, `GROUPING SETS` and `GROUPING()` to SQLite.
  - `CUBE(...)`, `GROUPING SETS`, a row value inside `ROLLUP(...)` (`ROLLUP(a, (a, b))`, error 1241), and `GROUPING()` in a `SELECT` without `ROLLUP` (error 1111) to MySQL.
  - `ROLLUP(...)` that is not one list of single values, `CUBE(...)`, `GROUPING SETS`, `GROUPING()`, and `WITH ROLLUP` or `ROLLUP(...)` with `ORDER BY` in the same `SELECT` (error 1221) to MariaDB. Sorting in an enclosing `SELECT` still works.
  - A grouping form next to another `GROUP BY` key (`GROUP BY a, ROLLUP(b)`, `ROLLUP(a), CUBE(b)`) to MySQL, MariaDB, ClickHouse and BigQuery; for Redshift only plain keys followed by one `ROLLUP(...)` or `CUBE(...)` are kept.
  - `ROLLUP(...)` or `CUBE(...)` inside `GROUPING SETS` to ClickHouse, and `GROUPING SETS` inside `GROUPING SETS` to Oracle, SQL Server, ClickHouse and BigQuery.
  - A positional `GROUP BY` key (`GROUP BY 1`, also inside `ROLLUP(...)`, `CUBE(...)` and `GROUPING SETS`) to Oracle and SQL Server, which read it as a constant (ORA-03162, error 164); for Redshift only inside `ROLLUP(...)`, `CUBE(...)` and `GROUPING SETS`.
  - An integer `GROUP BY` key from an Oracle or SQL Server source (`GROUP BY 1`, also inside `ROLLUP(...)`, `CUBE(...)` and `GROUPING SETS`) to every target that reads it as a select-list position. Oracle 23ai with the default `group_by_position_enabled = FALSE` reads it as a constant (`SELECT SUM(v) FROM t GROUP BY 1` returns one row; PostgreSQL and MySQL reject it as grouping by `SUM(v)`; `GROUPING SETS ((a, b), (1))` gives a grand total in Oracle and per-`a` subtotals in PostgreSQL); SQL Server rejects it (error 164).
  - A row value `GROUP BY` key that cannot be written as its columns, to MySQL, MariaDB, SQLite, SQL Server, Snowflake, BigQuery and Redshift, which have no row value key (errors 1241, "row value misused", 102; not documented for the last three): one holding an integer (`GROUP BY (1, a)`), which is a position in PostgreSQL but a constant in Oracle and ClickHouse, unless the source is PostgreSQL; and one under `WITH ROLLUP` / `WITH CUBE`. The same row is refused to PostgreSQL from any other source.
  - To Snowflake, the forms its documentation does not confirm: `ROLLUP(...)`, `CUBE(...)` or `GROUPING SETS` inside `GROUPING SETS`, a row value inside `ROLLUP(...)`, `CUBE(...)` or a grouping set, and a grouping form that is not the last `GROUP BY` key or not the only one (`ROLLUP(a), b`, `ROLLUP(a), CUBE(b)`). Snowflake documents `GROUP BY [key, ...,] ROLLUP | CUBE | GROUPING SETS (...)` over column aliases, positions and expressions, a grouping set being one of those or a parenthesized list.
  - `WITH ROLLUP` / `WITH CUBE` after `GROUP BY ALL`, and ClickHouse `WITH TOTALS`, to BigQuery and Redshift, which have neither modifier. Grouping is the only check for BigQuery and Redshift targets; their other constructs are still copied unchecked.
- `transpile` refuses a ClickHouse select-list alias reference that cannot be written as the aliased expression (#1042, see the ClickHouse alias entry under Fixed): an alias of an aggregate, window function or subquery used in `GROUP BY`, of an aggregate or window function used in `WHERE` or `JOIN ... ON`, of a window function used in `HAVING`, aliases that refer to each other, an alias of a constant used as a bare `GROUP BY` key (a literal for every target, any expression without a column for SQL Server), an alias of a nondeterministic call (`rand()`, `generateUUIDv4()`) read elsewhere in the `SELECT` (ClickHouse computes it once per row, live; each written-out copy would draw a new value), and aliases whose references would expand past 10,000 expression nodes. ClickHouse rejects the first four itself (ILLEGAL_AGGREGATION, checked live). Alias cycles it resolves its own way: it rejects some (UNKNOWN_IDENTIFIER) and runs `SELECT a AS b, b AS a` with the columns swapped, so no translation keeps the meaning. A literal key is a select-list position or an invalid key in the targets (PostgreSQL: "non-integer constant in GROUP BY"), and the copied alias name groups by a table column of that name (PostgreSQL returned one row per `t.x` where ClickHouse returned one row); SQL Server rejects a key without a column (error 164). v1.18.2 copied the reference, which the target read as a column.
- `gosqlx lint` exits with the same code for the same SQL whether it is a file, an inline argument or stdin (#1051). Error-severity violations (such as L002 mixed indentation) and syntax errors exit 1; warnings exit 1 only with `--fail-on-warn`; info violations (L005, L006, L008, L010) never fail the run.
  - Files used to exit 1 on any violation, including warnings and info, while inline SQL and stdin already followed the rule above. A file with only warnings or info now exits 0. CI jobs that should fail on warnings need `--fail-on-warn`.
- The GitHub Action's `lint: true` step now runs `gosqlx lint` on each file and fails the build at the `severity` input, as that input always claimed. It used to run `gosqlx analyze --all` as an advisory check that never failed the build and ignored `severity` and `rules`.
  - With the default `severity: warning` the step passes `--fail-on-warn`, so a workflow with `lint: true` now fails on warnings as well as on error-severity violations and syntax errors. Set `severity: error` to fail only on errors and syntax errors. `severity: info` behaves like `warning`, because info rules never fail `gosqlx lint`. Set `fail-on-error: false` to report lint failures as warnings without failing the build.
  - The `rules` input is not used (`gosqlx lint` always runs L001-L010); a non-empty value logs a warning. A new `lint-failed-files` output counts the files that failed.
  - With `gosqlx-version` pinned to v1.18.2 or earlier, `gosqlx lint` exits 1 on any violation in a file, so `severity: error` still fails on warnings and info with those CLIs.
- Transpile refuses a table, index or `ALTER TABLE` option that the target engine rejects or reads differently, instead of copying it (#1041). The error is a `*transpiler.UnsupportedConstructError` at the option's position. Each case was run on PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQL Server, Oracle 23ai, ClickHouse and SQLite 3.54; v1.18.2 copied the option and the engine rejected the output. Snowflake, BigQuery, Redshift and generic targets are not checked (#1044). Same-dialect output is unchanged. See "DDL options" in `docs/CLI_GUIDE.md`.
  - Oracle physical options outside Oracle: `PCTFREE`, `PCTUSED`, `INITRANS`, `MAXTRANS`, `STORAGE (...)`, `LOGGING`, `NOLOGGING`, `PARALLEL`, `NOPARALLEL`, `CACHE`, `COMPRESS ...`, `ROW MOVEMENT`, `SEGMENT CREATION`, `ORGANIZATION`, and index `ONLINE`, `REVERSE`, `GLOBAL`.
  - `TABLESPACE` for any other engine. Tablespace names belong to one server, and MariaDB accepts and ignores the clause.
  - MySQL `COMPRESSION=` and `ENCRYPTION=` to MariaDB (ER 1911), and `ENGINE=ARCHIVE` or `ENGINE=BLACKHOLE` to MariaDB, which does not load them.
  - MariaDB `PAGE_COMPRESSED`, `PAGE_COMPRESSION_LEVEL`, `PAGE_CHECKSUM`, `TRANSACTIONAL`, `ENCRYPTED`, `ENCRYPTION_KEY_ID`, `ENGINE=Aria`, `ROW_FORMAT=PAGE`, `ALGORITHM=NOCOPY` and `uca1400` / `nopad` collations to MySQL.
  - MySQL and MariaDB index and `ALTER TABLE` options (`ALGORITHM=`, `LOCK=`, `KEY_BLOCK_SIZE=`, `USING BTREE`, `ENGINE=`, `COMMENT=`, `DEFAULT CHARSET=` and the other table options) outside the two engines. Before, `ALTER TABLE` failed only at the target re-parse, and `CREATE INDEX ... ALGORITHM=INPLACE` was copied.
  - SQL Server `WITH (DATA_COMPRESSION = ...)` and other `WITH` options, `ON [filegroup]`, `TEXTIMAGE_ON` and `FILESTREAM_ON` outside SQL Server. An index `WITH (FILLFACTOR = n)` is kept for PostgreSQL.
  - PostgreSQL `WITH (fillfactor = ...)` and other storage parameters (index fill factor is kept for SQL Server), `USING heap`, `WITHOUT OIDS`, `ON COMMIT DROP`, `INHERITS`, `PARTITION OF`, `UNLOGGED`, `NULLS [NOT] DISTINCT`, `CREATE INDEX CONCURRENTLY`, index `USING gin` and other access methods before the column list, and `INCLUDE (...)` (kept for SQL Server) outside PostgreSQL. `ON COMMIT DELETE | PRESERVE ROWS` is kept for Oracle.
  - `PARTITION BY` outside MySQL and MariaDB. PostgreSQL rejects partition definitions, and MySQL and Oracle read a PostgreSQL `PARTITION BY HASH (id)` without partitions as a table of one partition. `HASH (col) PARTITIONS n` and `RANGE (col)` with integer `VALUES LESS THAN` bounds are kept between MySQL, MariaDB and Oracle, which read them the same way, when `col` is one integer column declared in the statement that every `PRIMARY KEY` and `UNIQUE` key includes. Oracle also accepts a character, date or `NUMBER` key, several key columns and keys without the partition column, which MySQL and MariaDB reject (`HASH (a, b)` is ER 1064 on MySQL 8.4 and MariaDB 11.8; a key without the column is ER 1503).
  - SQLite `STRICT` and `WITHOUT ROWID`, and Snowflake `CLUSTER BY`, `DATA_RETENTION_TIME_IN_DAYS` and `COPY GRANTS`, for the other engines.
  - Temporary tables. A session temporary table (`TEMPORARY`, `TEMP`, `LOCAL TEMPORARY`, and PostgreSQL's `GLOBAL TEMPORARY`, where `GLOBAL` is ignored) is refused for Oracle (ORA-14459, missing GLOBAL keyword) and SQL Server (which names it `#t`), and written `TEMPORARY` for MySQL, MariaDB and ClickHouse, which reject `TEMP` and `LOCAL`, and for SQLite, which rejects `LOCAL`. `GLOBAL TEMPORARY` from any other source keeps its permanent definition only on Oracle and is refused elsewhere: PostgreSQL ignores `GLOBAL` and drops the table at the end of the session. Oracle `PRIVATE TEMPORARY` and Snowflake `TRANSIENT` and `VOLATILE` tables are refused for the other engines.
  - `DROP TEMPORARY TABLE` outside MySQL, MariaDB and ClickHouse, and `DROP INDEX CONCURRENTLY` outside PostgreSQL. The other engines reject them or read `CONCURRENTLY` as the index name.
  - An option no table lists is refused for every checked target.
  - Of the golden transpile cells, 93 change: 208 statements now fail instead of printing SQL the target rejects or reads differently, 50 fail earlier with the construct named, and 90 existing table and index option errors now include the option's line and column. 3 SQLite `CREATE TEMP TABLE` statements are written `CREATE TEMPORARY TABLE` for MySQL, MariaDB and ClickHouse, and 8 MySQL `VALUES ROW(...)` statements now translate (see the `transpile-values-tvc` entry). 2 more Oracle cells fail for MySQL and MariaDB: `PARTITION BY HASH` on a `NUMBER` column.
- Transpiling input with no statements (empty, whitespace, comments or only `;`) returns empty output and succeeds, as format and validate already do (#1051). This applies to `gosqlx.Transpile` and `transpiler.Transpile` (`""`, nil), `gosqlx transpile` (prints nothing, exit 0), WASM `gosqlxTranspile`, the C binding and `pygosqlx.transpile` (`""`). These inputs used to fail with E2005 or `no SQL provided`. An unknown dialect is still an error.
  - `gosqlx transpile` also reads a file path given as its argument, as the other commands do, and keeps stdin as written, so error positions count leading blank lines. An argument that names no file is still inline SQL, so compact SQL such as `SELECT[a]FROM[t]` or `SELECT(1)/2` transpiles as before; if it does not transpile and looks like a path (`missing.sql`), the error reports the missing file along with the parse error.
  - The C binding's `gosqlx_transpile` result always includes `"sql"` (`""` on errors).
- Transpile refuses two constructs it used to copy into SQL the target rejects. The error is a `*transpiler.UnsupportedConstructError`. Parsing is unchanged, and same-dialect and generic output is unchanged.
  - `LAG` and `LEAD` with a default value (third argument) to MariaDB and Redshift, whose `LAG` / `LEAD` take only `(expr [, offset])`. MariaDB 11.8 rejects `LAG(a, 1, 0)` with ER 1064; Redshift's reference has no default argument (no local engine was run). A `NULL` default is what the call returns past the window edge anyway, so it is dropped (`LEAD(a, 2, NULL)` becomes `LEAD(a, 2)`) instead of refused. Any other default is refused rather than rewritten as `COALESCE(LAG(a, 1), d)`, which also replaces a NULL that the row read holds.
  - Oracle `ALTER VIEW` actions that only Oracle has, for every other target: `COMPILE`, `READ ONLY`, `READ WRITE`, `EDITIONABLE`, `NONEDITIONABLE`, `ADD` constraint, `MODIFY CONSTRAINT` and `DROP CONSTRAINT | PRIMARY KEY | UNIQUE`; and Oracle `ALTER MATERIALIZED VIEW ... COMPILE`. They were copied as written for PostgreSQL, MySQL, MariaDB, SQL Server, Snowflake, BigQuery and Redshift (MariaDB 11.8 rejects `ALTER VIEW v COMPILE` with ER 1064), and failed only at the target re-parse for SQLite and ClickHouse. Other `ALTER VIEW` forms are copied as before.
  - Of the golden transpile cells, 9 change, all for the MariaDB target: a `LAG` or `LEAD` with a default of `0` in 9 corpus files now fails instead of printing SQL MariaDB rejects.
- `transpile` refuses SQL-level prepared statements for a target that writes
  them differently, instead of copying them (#1043). MySQL
  `PREPARE s FROM '...'` is refused for PostgreSQL, which reports a syntax
  error at `FROM`. PostgreSQL `PREPARE s AS ...`, `EXECUTE s (1)` and
  `DEALLOCATE s` are refused for MySQL (error 1064). Every `PREPARE`,
  `EXECUTE` and `DEALLOCATE` is refused for targets without these commands
  (SQL Server, Oracle, SQLite, Snowflake, ClickHouse, BigQuery).
  `EXECUTE s` and `DEALLOCATE PREPARE s` are still kept between MySQL and
  PostgreSQL. The error is an `UnsupportedConstructError` at the statement.
- `transpile` refuses procedural units that the target does not run, instead
  of copying them (#1043). The error is an `UnsupportedConstructError` at the
  statement. Output that used to be produced and is now an error:
  - Procedures, functions, triggers and blocks of another procedural family
    for BigQuery and Redshift. PostgreSQL and Redshift are one family, so a
    Redshift PL/pgSQL procedure is now kept for PostgreSQL.
  - PostgreSQL units that Redshift does not run, for Redshift: `DO` blocks,
    `CREATE FUNCTION` in any language but `sql` and `plpythonu` (PL/pgSQL
    included) or without an `AS $$...$$` body, `CREATE PROCEDURE` in any
    language but `plpgsql`, `CREATE TRIGGER`, `CREATE EVENT TRIGGER` and
    `CREATE TYPE`. PL/pgSQL procedures, SQL and `plpythonu` functions and
    `CALL` are still kept.
  - PostgreSQL functions and procedures that Redshift's grammar of the
    command rejects, for Redshift. The message gives the reason. For a
    function: named arguments on a SQL function, no `VOLATILE`, `STABLE` or
    `IMMUTABLE` (none is added), `RETURNS SETOF` or `RETURNS TABLE`, or a
    body that is not one `SELECT` without `FROM`, `INTO`, `WHERE`,
    `GROUP BY`, `ORDER BY` or `LIMIT`. For both: argument modes on a
    function and `VARIADIC` on a procedure, argument defaults, more than 32
    arguments (32 input and 32 output for a procedure), `SET ... FROM
    CURRENT`, and clauses Redshift does not have (`STRICT`, `PARALLEL`,
    `COST`, `TRANSFORM`, `SECURITY` on a function, ...).
  - Redshift `plpythonu` functions, `CREATE EXTERNAL FUNCTION` and
    `CREATE LIBRARY` for PostgreSQL, which has none of them. Redshift
    procedures and SQL functions are still kept.
  - PostgreSQL `CREATE EVENT TRIGGER` and MySQL `CREATE EVENT` for targets of
    another procedural family. MySQL events are kept for MariaDB.
- `transpile` now keeps the meaning of SQL that both dialects accept but evaluate differently, where the tree proves it (#1050). Each rewrite was compared row by row on PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQL Server, Oracle 23ai, ClickHouse 26.11 and SQLite 3.54.
  - Default NULL ordering. When the source and target sort NULLs differently (PostgreSQL, Oracle, Snowflake and Redshift put them last ascending; MySQL, MariaDB, SQL Server, SQLite and BigQuery first; ClickHouse last both ways), every ORDER BY (query, set operation, window, `WITHIN GROUP`, aggregate) gets the source's placement: `NULLS FIRST` / `NULLS LAST` where the target accepts it, else a leading `CASE WHEN x IS NULL THEN 1 ELSE 0 END` key for MySQL, MariaDB and SQL Server. `ORDER BY a` from PostgreSQL to SQL Server becomes `ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a`; to SQLite, `ORDER BY a NULLS LAST`. A sort key with `OR`, `AND`, `NOT`, a comparison, `BETWEEN`, `IN` or `LIKE` is parenthesized in the test (`CASE WHEN (a OR b) IS NULL ...`); unparenthesized, `IS NULL` bound to its last operand. Positions and aliases are resolved to the select-list expression.
  - An explicit `NULLS FIRST` / `NULLS LAST` sent to MySQL, MariaDB or SQL Server, which reject it, is dropped when it matches the target's default and becomes the `CASE` key otherwise.
  - A `SELECT DISTINCT` or set operation that needs a `CASE` key for SQL Server, and a `SELECT DISTINCT` sorted by an expression for MySQL, is sorted as a derived table: `SELECT * FROM (<query>) ordered ORDER BY ...`, with each key spelled as the result column it sorts (`ORDER BY t.a` and `ORDER BY 1` become `ORDER BY a`, or the column's alias). A call that never returns NULL, such as `RAND()`, gets no `NULLS` clause or `CASE` key, and `ORDER BY NULL`, which sorts nothing and which PostgreSQL and SQL Server reject, is dropped from a query's `ORDER BY` (kept, without a `NULLS` clause, in a window). A sort key that cannot be resolved is refused with an error naming NULL ordering where it used to be copied: a position over `*`, an unnamed or repeated column of a set operation for SQL Server, an unnamed expression column of a set operation for MySQL and MariaDB, a `SELECT DISTINCT` whose select list has an unnamed expression and that needs the derived table (`SELECT DISTINCT a + 1 FROM t ORDER BY a + 1` to SQL Server or MySQL; name the column), and a `SELECT DISTINCT ... INTO` that would need the derived table.
  - `date + n`, `date - n` and `date - date`, when the tree proves a `DATE` operand and a whole number, become `DATEADD` / `DATEDIFF` for SQL Server, `DATE_ADD` / `DATE_SUB` / `DATEDIFF` for MySQL and MariaDB and `DATE(d, '+n days')` / `JULIANDAY` for SQLite: `CURRENT_DATE + 1` from PostgreSQL used to give a number on MySQL (`20261215`) and SQLite (`2027`) and an error on SQL Server. A date plus an operand of unknown type (a column) is refused for those targets. `CURRENT_DATE` sent to Oracle becomes `TRUNC(CURRENT_DATE)`.
  - Oracle `CURRENT_DATE` is the date and time in the session time zone. For PostgreSQL, MySQL, MariaDB, Snowflake and ClickHouse it is now written `CURRENT_TIMESTAMP` (it was copied, or `CAST(GETDATE() AS DATE)` for SQL Server, and lost the time of day), and refused instead of copied, like `SYSDATE`, in date arithmetic (`CURRENT_DATE + 1`, `d - CURRENT_DATE`), in `ROUND` and in `TRUNC` to a unit other than the day. `TRUNC(CURRENT_DATE)` and `TRUNC(CURRENT_DATE, 'DD')` (also `'DDD'`, `'J'`) become `CURRENT_DATE` for PostgreSQL, Snowflake, ClickHouse, Redshift and BigQuery and `CURDATE()` for MySQL and MariaDB, which follow the session time zone too. For SQL Server, which has no session time zone (`GETDATE()` is the server's local time), and SQLite, whose `'now'` is UTC, Oracle `CURRENT_DATE` and `TRUNC(CURRENT_DATE)` are now refused instead of copied or written `CAST(GETDATE() AS DATE)` / `CURRENT_TIMESTAMP`. `TRUNC(SYSDATE)` stays refused: `SYSDATE` is in the Oracle server's operating-system time zone, which no target's current date follows. Bare `CURRENT_DATE` to BigQuery, Redshift and generic, which have no support table, is still copied unchanged.
  - String aggregate ordering is written in the target's form where `transpile` already carries the function: `STRING_AGG(x, s ORDER BY k)` from PostgreSQL or BigQuery becomes `STRING_AGG(x, s) WITHIN GROUP (ORDER BY k)` for SQL Server (with the NULL-ordering `CASE` key), and SQL Server's `WITHIN GROUP` form becomes `STRING_AGG(x, s ORDER BY k)` for PostgreSQL, BigQuery and SQLite; both used to be copied and rejected by the target. MySQL and MariaDB `GROUP_CONCAT(x ORDER BY k SEPARATOR 's')` becomes `GROUP_CONCAT(x, 's' ORDER BY k)` for SQLite (3.44+), which rejected `SEPARATOR`, and SQLite `group_concat(x, 's')` becomes `group_concat(x SEPARATOR 's')` for MySQL and MariaDB, where the copy concatenated `x` and `'s'` on each row (`c,,b,,a,`).
  - Newly refused string aggregates, whose copy the target rejected or read differently: `STRING_AGG(DISTINCT ...)` to SQL Server (no `DISTINCT` form); any aggregate with `ORDER BY` inside the call (`STRING_AGG`, `GROUP_CONCAT`, `ARRAY_AGG`, `JSON_ARRAYAGG`) to ClickHouse, which has no such ordering (a syntax error there); MySQL `GROUP_CONCAT` of several expressions, or with `DISTINCT` and a separator other than `','`, to SQLite (SQLite reads a second argument as the separator and allows `DISTINCT` with one argument only); and SQLite `group_concat` with a separator that is not a string literal to MySQL and MariaDB, whose `SEPARATOR` takes a literal only.
  - Date arithmetic from MySQL, MariaDB and SQLite, where `date + n` is numeric arithmetic on the date (`DATE '2026-12-31' + 1` is `20261232`, or `2027` on SQLite), is refused for other targets instead of copied, where it added days.
  - MySQL, MariaDB and ClickHouse `a DIV b` becomes `DIV(a, b)` (PostgreSQL, BigQuery), `a / b` or `CAST(a / b AS BIGINT)` (SQL Server), `TRUNC(a / b)` (Oracle, Snowflake, Redshift) or `CAST(a / b AS INTEGER)` (SQLite). `/` between whole-number literals or integer casts from PostgreSQL, SQL Server, SQLite or Redshift, which truncates there, becomes `a DIV b` for MySQL, MariaDB and ClickHouse, `TRUNC(a / b)` for Oracle and Snowflake and `DIV(a, b)` for BigQuery: `7 / 2` was `3.5` on those targets instead of `3`. The same division from MySQL, MariaDB, Oracle, ClickHouse, Snowflake or BigQuery, which divide exactly, becomes `7 * 1.0 / 2` for PostgreSQL, SQL Server, SQLite and Redshift: it was `3` there instead of `3.5`.
  - `CAST` types MySQL 8.4 or MariaDB 11.8 reject are written in the type with the source's meaning: integer types become `SIGNED` (MariaDB keeps `INT` and `INTEGER`), `VARCHAR(n)` becomes `CHAR(n)` (MariaDB keeps it), `TEXT` and bare `VARCHAR` become `CHAR`, `NUMERIC(p,s)` becomes `DECIMAL(p,s)`, `REAL`, `FLOAT` and `DOUBLE PRECISION` become `FLOAT` or `DOUBLE` by the source's width and `TIMESTAMP` becomes `DATETIME(6)`. A bare `DECIMAL` or `NUMERIC` gets the source's default precision (Oracle and Snowflake `DECIMAL(38,0)`, SQL Server `DECIMAL(18,0)`, ClickHouse `DECIMAL(10,0)`). Where the source truncates the dropped digits and MySQL and MariaDB round them, the operand is truncated first: an integer cast from SQL Server, ClickHouse or SQLite becomes `CAST(TRUNCATE(x, 0) AS SIGNED)` (`CAST(3.7 AS INT)` is `3` there, `4` on MySQL), and a ClickHouse `Decimal(p, s)` cast `CAST(TRUNCATE(x, s) AS DECIMAL(p,s))`.
  - These `CAST`s to MySQL or MariaDB are now refused instead of copied; both engines rejected the copied SQL: `BOOLEAN`, time-zone-aware types (`timestamptz`, `TIMESTAMP_LTZ`), `JSON` to MariaDB, SQL Server `TIMESTAMP` (a row version, not a date and time), and a bare `NUMERIC` or `DECIMAL` whose source keeps more digits than MySQL's `DECIMAL(10,0)` (PostgreSQL `NUMERIC`, Oracle `NUMBER`, generic `DECIMAL` and `NUMERIC`).
  - A SQLite `CAST(x AS NUMERIC)` or `DECIMAL`, with or without a precision, to MySQL or MariaDB is now refused instead of copied: SQLite ignores the precision (`CAST(1.555 AS DECIMAL(10,2))` is `1.555`), while MySQL and MariaDB round to it (`1.56`).
  - `x + n`, `x - n` and `a - b` where the tree shows an operand to be a date or time it cannot rewrite (a `TIMESTAMP` or Oracle `DATE` cast, `now()`, `TO_DATE(...)`, ClickHouse `toDate(...)`, or `MAX`, `COALESCE` or `CASE` of those) is now refused from PostgreSQL, Oracle, Snowflake, Redshift, ClickHouse and BigQuery to MySQL, MariaDB and SQLite instead of copied: the source does date arithmetic there and these targets return a number (`20261232`). A column, parameter or other call of unknown type is still copied (`UPDATE t SET n = n + 1` transpiles as before); write `CAST(d AS DATE) + 1` to have a `DATE` column's arithmetic rewritten.
  - `ORDER BY` and `LIMIT` after a set operation sent to ClickHouse, which applies them to the last `SELECT` only, now sort and limit the whole result: `SELECT a FROM t UNION ALL SELECT b FROM u ORDER BY a LIMIT 5` becomes `SELECT * FROM (SELECT a FROM t UNION ALL SELECT b FROM u) ordered ORDER BY a LIMIT 5`. From ClickHouse, the trailing clauses stay on the last `SELECT`: `... UNION ALL SELECT b FROM u ORDER BY b LIMIT 1` becomes `... UNION ALL (SELECT b FROM u ORDER BY b LIMIT 1)`.
  - SQL Server applies `ORDER BY ... OFFSET/FETCH` after a set operation in a derived table, CTE or subquery to the last `SELECT` only. Such a set operation sent to SQL Server is now sorted as a derived table (`SELECT TOP 5 * FROM (<set operation>) ordered ORDER BY ...`), and one read from SQL Server keeps the clauses on the last `SELECT`. A position key in that derived table is written as the column name (`ORDER BY 1` becomes `ORDER BY a`).
  - A set-operation operand with its own `ORDER BY` or row limit, `(SELECT ... ORDER BY x LIMIT n) UNION ...`, is written as a derived table, `SELECT * FROM (SELECT TOP n ... ORDER BY x) operand`, for SQL Server and Redshift, which reject the clauses there; SQLite gets every parenthesized operand in that form, as it rejects them all. A later SQL Server operand's unnamed column is named `c<position>`; an unnamed column of the first operand, which names the result, is refused. An operand `ORDER BY` without a row limit, which orders nothing the set operation keeps, is dropped for SQL Server and Oracle (Oracle rejects it).
  - A sort key that repeats an earlier one (`ORDER BY a, t.a DESC`, or `ORDER BY x, 1` where 1 is `a AS x`) is dropped for SQL Server, which rejects it (Msg 169); every engine sorts by the first occurrence only. This applies to every `ORDER BY`, windows and `WITHIN GROUP` included.
  - `UNION DISTINCT`, `INTERSECT DISTINCT` and `EXCEPT DISTINCT` are written without `DISTINCT` for SQL Server and SQLite, which reject the word, and a bare `UNION`, `INTERSECT` or `EXCEPT` is written with `DISTINCT` for BigQuery and ClickHouse. The meaning is the same, except on ClickHouse, which rejected a bare `UNION` and read a bare `INTERSECT` or `EXCEPT` as `ALL` (`(1, 1, 2) INTERSECT (1, 1)` is 2 rows there, 1 on PostgreSQL).
  - A bare ClickHouse `INTERSECT` or `EXCEPT`, which keeps duplicate rows, is written `INTERSECT ALL` / `EXCEPT ALL` for PostgreSQL, MySQL, MariaDB, Oracle and generic, and is now refused instead of copied for SQL Server, SQLite, Snowflake, BigQuery and Redshift, which have no `ALL` form. Write `INTERSECT DISTINCT` if duplicates do not matter.
  - To ClickHouse, which returns the type's default value (`0`, `''`) where the other engines return NULL, `LAG(v)` and `LEAD(v, n)` get an explicit NULL default (`LAG(v, 1, NULL)`), and a query with `ROLLUP`, `CUBE`, `GROUPING SETS` or `WITH ROLLUP` / `WITH CUBE` gets `SETTINGS group_by_use_nulls = 1`, so subtotal rows have NULL grouping columns as in the source. From ClickHouse to any other target, `lag` / `lead` without a default value are now refused instead of copied: ClickHouse returns the column type's default past the window edge for a column that is not `Nullable` (`0`, `''`, `1970-01-01 00:00:00`) and NULL for a `Nullable` one, and the tree cannot tell which; write the default (`lag(v, 1, 0)` or `lag(v, 1, NULL)`), which every engine reads the same way and which is copied. ClickHouse `lagInFrame` / `leadInFrame`, which no other engine has and which read only rows inside the window frame, are refused too. The ClickHouse parser now also accepts `SETTINGS` after a query that starts with `WITH`.
- `transpile` now translates bind parameters and engine variables per target,
  or refuses them, instead of copying them (#1043). The full matrix is in
  `docs/CLI_GUIDE.md` (Bind parameters and engine variables). The refusals
  below apply only when translating to another dialect: transpiling to the
  same dialect, or from generic, is unchanged and keeps the SQL as written
  (`snowflake` to `snowflake` keeps `SELECT :01`, `SELECT ?, :1` and
  `SELECT :0`). For a generic target only `$0`, `?0` and `:0` are refused.
  Output that used to be produced and is now an error:
  - PostgreSQL and Redshift `$n` for SQL Server and ClickHouse, and for
    MySQL, MariaDB, Oracle and BigQuery when a parameter is used twice or out
    of order (`a = $2 AND b = $1`): those targets bind by position.
  - `$0`, SQLite `?0` and Snowflake `:0`, for every other target, generic and
    PostgreSQL to Redshift included ("PostgreSQL parameters start at $1").
  - SQLite `?`, `?NNN`, `:name`, `$name`, `@name` and `$1` for SQL Server and
    ClickHouse; named ones for PostgreSQL, Redshift, MySQL, MariaDB and
    Snowflake.
  - SQLite `$1..$n` out of order. SQLite numbers these named parameters by
    first use, so they are kept for PostgreSQL only when first used in the
    order 1..n, and become Oracle `:1..:n` only when also used once each
    (Oracle binds `:n` by position).
  - A Snowflake statement that mixes `?` and `:N`, and Snowflake `:N` with a
    leading zero (`:01`), which Snowflake does not document.
  - Oracle `:n` for PostgreSQL, Redshift, MySQL, MariaDB, BigQuery and
    Snowflake unless `:1..:n` are each used once, in order (then they become
    `$n`, `?` or `:n`). Oracle binds `:n` by name or by position depending on
    the driver, and only that form means the same either way. Oracle
    `:name` is still refused for these targets.
  - Two SQLite parameters that Oracle or BigQuery would merge (`:a` and `:A`,
    `:a` and `$a`), and a name Oracle rejects: a reserved word such as
    `:from` (ORA-01745), a name that does not start with a letter (`:_x`),
    or one longer than 128 bytes (ORA-00972). Names with non-ASCII letters
    (`:größe`) are carried as before. Also a name BigQuery rejects.
  - A statement that mixes positional and named parameters, or skips a
    parameter number (`?` with `?3` and no parameter 2).
  - Engine variables outside their family: MySQL and MariaDB `@v` and `@@v`
    (kept between MySQL and MariaDB), SQL Server `@v` and `@@ROWCOUNT`,
    BigQuery `@@v`, Snowflake `$v`, `$1` and `@stage`, ClickHouse `{v:T}`.
    PostgreSQL read MySQL `@v - 1` as the absolute value of `v - 1`.
  - A parameter in a parsed part the transpiler copies as written
    (`XMLTABLE`). Text inside string literals is not examined.
  Placeholders inside a procedure, function, trigger or block kept as written
  (Oracle `:NEW.col`, SQL Server `@p`) are left to the procedural-body rule.
  Each refusal is an `UnsupportedConstructError` at the parameter, raised by
  the rewrite stage.
- Parsing changes that come with this: the Snowflake dialect now accepts `?`
  and `:N` parameters, and the SQLite dialect reads a parameter the way
  SQLite does. `:1a`, `$1a` and `@1` are one parameter, and so are the
  Tcl-style forms `$a::b`, `$::a` and `$a(1)` (SQLite has no `::` cast). An
  `@name` now stops at the end of the name. `SELECT @group by x` used to be
  read as one parameter named `group by` and is now an error, as it is in
  SQLite. `SELECT @grouping sets` is also an error now, because `sets` is not
  accepted as a bare column alias (`SELECT 1 sets` was already an error).
- Transpile refuses a call named `VALUES(...)` from a source other than MySQL, MariaDB, ClickHouse or generic, with a `*transpiler.UnsupportedConstructError` at the call. These parsers read `x IN (VALUES (1), (2))` as the call `VALUES(1)` and the value `(2)`, because Oracle and SQL Server reject a `VALUES` list there (Oracle 23ai: ORA-63813; SQL Server: incorrect syntax near `VALUES`) and have no `VALUES` function. Before, an Oracle or SQL Server source printed `IN (VALUES(1), (2))` for the other targets, which SQL Server and Oracle reject. MySQL and MariaDB targets already refused the call.
- Transpile refuses a `VALUES` query in a position the target engine rejects, with a `*transpiler.UnsupportedConstructError`, instead of copying it. MySQL's `VALUES ROW(...)` rows are now written plainly for other targets, so these positions are checked first:
  - SQL Server and Oracle: a `VALUES` statement, set operand, CTE body, or scalar, `ANY` or `ALL` subquery (SQL Server takes a table value constructor only as a derived table or `INSERT` rows; Oracle 19c has none, and 23ai one only in `FROM`). A derived table `FROM (VALUES ...) AS x (a, b)` is kept.
  - SQL Server: a `VALUES` derived table without column names (Msg 8155).
  - ClickHouse: a `VALUES` statement or set operand (Code 62 on ClickHouse 26.11, which runs the other positions).
  - The MySQL / MariaDB function `VALUES(col)` to any other target. It names the new row only in `ON DUPLICATE KEY UPDATE` and returns NULL elsewhere; no other engine has it. Before, `SELECT VALUES(a) FROM t` was copied.
  - Of the golden transpile cells, 16 change: `VALUES` statements, `VALUES` CTE bodies and set operands now fail for SQL Server, Oracle and ClickHouse, and an unnamed `VALUES` derived table fails for SQL Server, instead of printing SQL those engines reject.
- SQL Server: `name::member` parses as a static member of a type (`ast.StaticMemberExpression`), not a cast (`ast.CastExpression`), and `SQL()` and `format` write it as written: `x::int` stays `x::int` instead of `CAST(x AS int)`. SQL Server has no `::` cast; it reads `x` as a type and `int` as its member (error 243 when `x` is a column), so the `CAST` gave the statement another meaning. Code that walks the tree for casts in SQL Server input sees a `StaticMemberExpression` with `Target`, `Member` and `Args` instead. Other dialects are unchanged. Parse acceptance only grows (#1045).
- `transpile` from SQL Server to another dialect now refuses every `::` with an `*UnsupportedConstructError`, instead of rewriting it to a `CAST` with another meaning. Newly refused, each of which v1.18 rewrote to `CAST(...)`: `x::int`, `x::INT`, `x :: int`, `[x]::int`, `t.x::int`, `x::varchar(10)`, `x::varchar(max)`, `x::decimal(10,2)`, `x::NUMERIC(10, 2)`, `x::bigint(1)`, `x::Foo`, `x::Foo()`, `x::Foo(1)`, `x::Foo(1, 2)`, `[x]::Foo(1)`, `t.x::Foo(1)`, `t.geography::Point(1, 2, 4326)`, `s.T::M`, `s.T::M()`, `s.T::M(1)`, `[s].[T]::M`, `db.s.T::M`, `hierarchyid::GetRoot()`, `x::"MyType"`, `x::[MyType]`, `x::Foo.Bar`, `x::public.mood`, chained `x::int::varchar(10)`, and the forms SQL Server itself rejects: `'a'::int`, `1::int`, `N'a'::int`, `NULL::int`, `@v::int`, `(x)::int`, `(x + 1)::int`, `(SELECT 1)::int`, `f(x)::int`, `CAST(x AS int)::int`, `x.value('a')::int`, `x::double precision`, `x::character varying(10)`, `x::timestamp with time zone`, `x::signed int`. This holds wherever the `::` appears (select list, `WHERE`, `ORDER BY`, `GROUP BY`, `INSERT ... VALUES`, `UPDATE ... SET`, column `DEFAULT` and `CHECK`). `transpile` from SQL Server to SQL Server keeps them. Legacy fingerprints (`fingerprint.ModeLegacy`) keep the v1.18 `CAST(x AS int)` normal form byte for byte for every input v1.18 accepted, and version 2 fingerprints are unchanged.
- Migration for code built against an unreleased v1.19 development snapshot (#1040): the `CastExpression.StaticMember` field is gone. No release had it (v1.18.2 and earlier have neither the field nor `::` static members), so released v1.18 code needs no change. Code that tested `cast.StaticMember` now matches `*ast.StaticMemberExpression` instead: `Target` is the expression before `::` (the former `CastExpression.Expr`), `Member` the member name (the former `CastExpression.Type`; with `Verbatim` set it holds a multi-word type spelling such as `double precision` written back as is), `Args` the call arguments (nil for a property, which sets `Property`), and `MemberQuote` the delimiter of a bracketed or quoted member name. Parse with `parser.WithLegacyExpressionShapes` to get the v1.18 `CastExpression` (without `StaticMember`) for every form v1.18 accepted.
- `transpile` refuses Snowflake `COPY INTO` and `CREATE TASK`, Oracle materialized view logs and `ALTER ... COMPILE` for any other known target with an `UnsupportedConstructError` naming the statement (#1047). Before, `CREATE TASK` was printed unchanged for PostgreSQL and other targets that have no tasks, and the others failed only in the final re-parse. The same dialect writes them back unchanged; a `generic` target is still written unchecked. Triggers are refused across dialect families as before.
- `transpile --from oracle` translates `WHERE ROWNUM <= n` (or `ROWNUM < n`, also written `n >= ROWNUM`), as a top-level `AND` term of a query with no `ORDER BY`, `GROUP BY`, `HAVING`, `DISTINCT`, aggregate or window function, existing row limit, `FOR UPDATE`, or derived table or CTE with its own `ORDER BY` (read directly, through a derived table or through another CTE), into the target's row limit: `LIMIT n` (MySQL, MariaDB, SQLite), `FETCH FIRST n ROWS ONLY` (PostgreSQL, Snowflake, ClickHouse) and `ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH FIRST n ROWS ONLY` (SQL Server). Every other use of `ROWNUM` is still refused, because `ROWNUM` is applied before sorting, grouping and aggregation and a row limit after them. The translated and refused forms were run on Oracle 23ai, PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, SQLite and ClickHouse.
- `transpile` to MySQL, MariaDB or SQL Server refuses a derived table without an alias (`FROM (SELECT ...) WHERE ...`), which those engines reject (MySQL error 1248, a syntax error in the others). It used to print the query unchanged. Oracle, PostgreSQL, SQLite, Snowflake and ClickHouse accept it and are unchanged.
- The typed nodes of #1047 (see Breaking Changes) also change what other APIs report for these statements:
  - Formatting applies keyword case and layout to these statements and formats a nested query or trigger body (it used to keep the whole statement as written). In the readable layout each trigger body statement, and the `END` of a block body, starts on its own line. A verbatim leaf such as a PL/SQL block body is still kept as written. Oracle triggers keep their final `;`.
  - Metadata (`ExtractTables`, `ExtractColumns`, `ExtractMetadata`, `gosqlx analyze`) now reports the table of a trigger or materialized view log, the target and source tables of `COPY INTO`, and the tables and columns inside trigger and task bodies; these statements used to report nothing.
  - Lint rules now see the queries inside `COPY INTO`, trigger and task bodies, so for example L016 (`SELECT *`) and L017 (no `WHERE`) can report them.
  - `ast.UncheckedStatements` reports a trigger's or Snowflake task's verbatim body with the body's own kind and position (`BEGIN`, `SET`, `CALL`, `EXECUTE`, ...) instead of `CREATE TRIGGER`, and no longer reports a trigger whose body is fully parsed (a PostgreSQL `EXECUTE FUNCTION` trigger, a SQLite trigger), a task running a parsed statement, or an Oracle `ALTER ... COMPILE`. A `CREATE TASK` kept verbatim as a whole is now reported as `CREATE TASK`, like other verbatim procedural code; it was not reported before.
  - The security scanner scans these statements as their source text, as before, so its findings do not change. A parsed node whose fields or nested statements were changed afterwards no longer matches that text (`ast.CurrentSourceText`), so its current fields and bodies are scanned instead.
  - The default fingerprint is unchanged (it is computed from tokens).
- Metadata no longer lists a Snowflake stage as a table: `SELECT $1 FROM @stage` and `COPY INTO t FROM (SELECT $1 FROM @stage)` report no table for `@stage` (they used to report `@stage`). A quoted name such as `"@s"` is a table and is still reported, as is a SQL Server table variable (`FROM @t`).

### Fixed
- Fix `Tokenizer.SetLogger`, which never logged: `Tokenize` reset the tokenizer first and cleared the logger. The logger now persists across `Tokenize` and `Reset` calls, like the dialect, and `PutTokenizer` clears it.
- `pygosqlx` raises `TypeError` for non-`str` SQL (for example `parse(None)`, which raised `AttributeError`), and `ValueError` for SQL containing an embedded NUL (it was silently truncated at the NUL) or a lone surrogate.
- The macOS `libgosqlx.dylib` built by `pkg/cbinding/build.sh` now uses the install name `@rpath/libgosqlx.dylib`, so programs linked against it no longer depend on the build directory.
- The WASM exports (`gosqlxParse`, `gosqlxFormat`, `gosqlxLint`, `gosqlxValidate`, `gosqlxAnalyze`, `gosqlxHighlight`) return a `SQL must be a string` error for non-string SQL instead of parsing text such as `<number: 5>`.
- The GitHub Action now passes the `dialect` input to the format-check and lint steps, as the validate step already did.
- The website playground lists BigQuery and Redshift in its dialect menu; both dialects were supported by the WASM build but could not be selected.
- Tutorial 1's `invalid.sql` is now genuinely invalid SQL, and Tutorial 2's formatter output matches `expected.sql` (leading commas indented with the column list).
- Inline SQL arguments and stdin are no longer refused when they start with a statement other than the old 15-keyword list.
  - `gosqlx validate|parse|analyze|format|lint` now accept inline SQL starting with any statement (`BEGIN`, `COMMIT`, `GRANT`, `CALL`, `DO`, `COPY`, `SET`, `VALUES`, `SYSTEM FLUSH LOGS`, `VACUUM`, ...), a comment or `(`, for example `gosqlx validate --dialect generic 'COMMIT;'` and `gosqlx validate '(SELECT 1) UNION (SELECT 2)'`.
  - Stdin is always SQL, so `printf -- '-- c\nSELECT 1\n' | gosqlx parse` and `echo 'BEGIN SELECT a FROM t1; END' | gosqlx analyze --dialect sqlserver` work.
  - Rule: an existing path is a file; an argument with no whitespace that contains a path separator or glob character, or ends in `.sql`/`.txt`, and does not exist fails with `file not found` (previously `invalid file path`); anything else is parsed as SQL. A misspelled keyword such as `SELEC * FROM t` or `SYSTM FLUSH LOGS` now gets a positioned parser error instead of "does not appear to be valid SQL". A lone word such as `backup` is no longer rejected up front: the parser reports it.
- Fix CLI robustness and determinism defects.
  - `gosqlx format --indent -1 'select 1'` no longer panics with a stack trace; `--indent` outside 0 to 8 (the range of `format.indent`) is an error: `indent must be between 0 and 8, got -1`.
  - `gosqlx config validate --file <missing|broken>` now prints the error; it used to exit 1 with no output. `gosqlx config show` names the file it loaded (`Source: .gosqlx.yml`) instead of always saying `default configuration`.
  - Quoted globs and directories work in `format` and `lint` like in `validate` (`gosqlx lint "*.sql"`, `gosqlx format -i dir/`); directories contribute only their `*.sql` files, so `format -i dir` no longer fails on `notes.txt`.
  - `format -i` and `format -o` end the file with a newline, like the stdout output.
  - `lint --security` also scans SQL given on stdin or inline (`echo '... OR 1=1' | gosqlx lint --security`) and fails when it finds something.
  - `watch` prints ANSI colours only to a terminal and honours `NO_COLOR`.
  - `parse` and `analyze` text output, and `optimize` suggestion OPT-016 (and therefore the playground's analyze), list their entries in a fixed order instead of Go map order.
  - `parse` reports the real `gosqlx` version as `parser_version` instead of the hard-coded `2.0.0-alpha`.
  - `format`, `analyze`, `parse`, `lint` and `watch` `--help` no longer claim `default: postgresql` for `--dialect`; no dialect is applied unless one is named.
- `CREATE TABLE t2 (LIKE t1 [INCLUDING ...])` under the generic dialect is now read as a `LIKE` element, as PostgreSQL, Redshift, MySQL and MariaDB already did, instead of a column named `LIKE` of type `t1`. `format` and `parse` therefore no longer print `"LIKE" t1` and the JSON AST carries a `LIKE` constraint rather than a column. SQLite and the other dialects are unchanged because a bare `like` can be a column name there.
  Under generic the form is only read as a `LIKE` element when a (possibly qualified) name is followed by `,`, `)`, `INCLUDING` or `EXCLUDING`, and a single data-type word before `,` or `)` (`like INT, b int`, `like text`) stays a column called `like`, so SQL accepted before this change keeps parsing with the same meaning.
- Every parse and validate error now carries a real line and column. Before, tokenizer errors, input without statements and MERGE errors were reported at `0:0` ("line 0, column 0") in the Go API, JSON output, LSP and MCP.
  - Tokenizer failures (unterminated string, quoted identifier or block comment) are wrapped as E2004 with the position the tokenizer found, for example `parser.ParseWithDialect("SELECT * FROM users WHERE name = 'bob;", keywords.DialectMySQL)` reports `1:34` instead of `0:0`.
  - The low-level `parser` package still reports E2005 for an empty `;` statement or comment-only input, now positioned at the `;` (or the end of the input) instead of `0:0`. The `gosqlx` package and every surface accept such input with zero statements (see Behavior changes).
  - `MERGE` without a `WHEN` clause (including `MERGE ... REMOVE DUPLICATES`) reports the token where `WHEN` was expected.
  - `gosqlx validate -f json` and `gosqlx parse -f json` add a structured `position` (`line`, `column`) to each error that has one.
  - An unterminated backtick identifier is reported as "unterminated backtick-quoted identifier" instead of "unterminated string literal".
  - Validating or parsing (`Validate*`, `Parse*`, `gosqlx validate`) a script with a lexical error later on now reports the earliest error: a syntax error in a complete statement before the bad token (`SELECT 1; SELEC FROM x; SELECT 'abc` reports the `SELEC` statement at `1:11`) wins over the lexical error. An error reported at the statement's own `;` (`SELECT 1 +;`) counts as inside the statement. Scripts whose only error is lexical are unchanged.
  - `CREATE VIEW` / `CREATE MATERIALIZED VIEW` errors in the view query report the position where the query broke instead of `0:0` (ClickHouse truncated-statement fuzz variants without a position: 1253 of 23079 before, 0 after).
- Fix SQL Server `type::Member(args)` static calls being formatted as casts, which changed their meaning: `SELECT geography::Point(1, 2, 4326)` now formats as itself instead of `CAST(geography AS Point(1,2,4326))`. SQL Server has no `::` cast, so `x::varchar(10)` and `x::int` are written back as they are too.
- `gosqlx format` and `gosqlx.Format` keep a comment inside a statement next to the token it was written against, instead of moving it in front of the statement.
  - A line comment that ends a source line stays after the token before it: `SELECT a FROM t -- hi` then `WHERE b=1` formats as `FROM t -- hi` above `WHERE b = 1`, not `-- hi` above `SELECT`. Any other comment goes in front of the token after it (`SELECT a, /* new */ b` keeps `/* new */` before `b`), with a space between it and the token before it unless that is an opening bracket (`SELECT 1 /* c */ ;` inside a T-SQL `BEGIN ... END` block, not `SELECT 1/* c */ ;`).
  - A comment that sat after the last token of a statement, before its `;`, goes after the statement.
  - Comments stay put when the renderer rewrites the tokens around them: `FROM t -- one` then `JOIN u` formats as `FROM t -- one` above `INNER JOIN u`. Only when no token near a comment can be matched at all does it go in front of its own statement, in source order. A comment never moves to another statement.
  - Procedure, function, trigger and PL/SQL bodies that GoSQLX keeps as written (for example `CREATE PROCEDURE ... AS BEGIN -- step 1` with `/* step 2 */` further down) keep their line breaks, relative indentation and every comment, optimizer hints and executable comments included, at their place instead of one line with the comments above it. Bodies without comments keep their source layout too (#1049).
  - MySQL `#` comments are treated as line comments when deciding whether the next text may follow on the same line.
  - `format.FormatASTChecked` has no tokens and still puts inner comments in front of the statement.
- `gosqlx format --dialect mysql` (and `mariadb`), `gosqlx.Format`/`FormatWithDialect` and `formatter.Formatter.Format` no longer fail with E2005 on input whose only statement is an executable comment, such as `/*! SET x=1 */;` or a mysqldump header of `/*!40101 ... */;` lines. `validate` accepts that input, and format now returns it exactly as written.
- The same entry points format MySQL/MariaDB scripts with a statement whose required syntax is inside an executable comment, such as `INSERT INTO t /*!VALUES (1)*/;` or `CREATE /*!50001 VIEW v AS SELECT 1 */;`, instead of failing with a parse error. `validate` accepts these, as the servers run them; format writes such a statement exactly as in the source, like every statement with an executable comment, and formats the others.
- `gosqlx format` and `gosqlx.Format` no longer change the meaning of a statement through identifier quoting or string-literal escaping.
  - A name the source delimited keeps its delimiters when the engine reserves the word. `SELECT "window", "do" FROM t WHERE "returning" = 1` (PostgreSQL), ``SELECT [Open], [Schema] AS [File] FROM [dbo].[Function]`` (SQL Server) and `SELECT "DATE", "COMMENT", "SIZE", "NUMBER" FROM "T"` (Oracle) used to lose their quotes and become invalid SQL. SQLite `"isnull"` and `"notnull"` keep their quotes too. The reserved-word lists are taken from each engine's documentation (PostgreSQL, Redshift, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery).
  - A lone double-quoted token that the dialect may read as a string stays quoted in MySQL, MariaDB, SQLite and BigQuery: `WHERE k = "gold"` is no longer rewritten to the column reference `k = gold`.
  - A reserved word written bare as an alias is written bare again, so `SELECT 1 AS share` (Snowflake) no longer becomes the lower-case identifier `"share"`, and `SELECT a AS share` / `SELECT 1 AS next` (MySQL, MariaDB) no longer fail with "formatted output writes ... in ANSI double quotes".
  - BigQuery `` `project.dataset.table` `` is written back as that single token, so formatting no longer fails with "drops the quotes of identifier" and is idempotent (it used to alternate between `` proj.ds.`t` `` and `proj.ds.t`). The same applies to a MySQL `` `a.b` `` table name, which used to become ``a.`b` `` (database a, table b).
  - BigQuery string literals decode the `\uhhhh`, `\Uhhhhhhhh` and `\ooo` escapes, so `'é'` formats as `'é'` instead of the different value `'\\u00e9'`, and an embedded quote is written `\'` (BigQuery does not read a doubled `''`): `'it\'s'` stays `'it\'s'`.
  - A MySQL or MariaDB string literal written with a real line break keeps it as a line break, which is valid with and without `NO_BACKSLASH_ESCAPES`, instead of rewriting it to `\n`. A literal written with the `\n` escape keeps the escape.
  - `gosqlx format`, `gosqlx.Format` and `gosqlx transpile` now fail with a clear error when a name's delimiters cannot be kept (a quoted part that contains a dot next to other parts, such as `s."a.b"` or ``x.`p.d` ``, or a quoted token with more than three dots) instead of writing a different name. The statement still parses and validates.
  - When the MySQL/MariaDB double-quote check refuses a statement, the message now names the first offending token in the output instead of a random one.
- `gosqlx format` now handles MySQL/MariaDB `DELIMITER` scripts and `DESCRIBE`/`DESC` statements instead of failing the whole file.
  - A script with `DELIMITER $$ ... DELIMITER ;` is split with the same splitter `validate` uses; each statement is formatted and written with the terminator in force, and the `DELIMITER` lines are copied through unchanged.
  - `DESCRIBE users`, `DESC TABLE orders` (Snowflake, ClickHouse) and `DESCRIBE STAGE s` keep their keyword, object kind and name, and no longer abort the rest of the script (`echo 'DESCRIBE orders' | gosqlx format --dialect mariadb`).
- `SplitStatements` and `ParseReaderMultiple` no longer cut Snowflake and Redshift `$$ ... $$` procedure bodies at their inner semicolons.
  - `CREATE PROCEDURE p() ... AS $$ BEGIN INSERT INTO t VALUES (1); RETURN 1; END; $$;` is one statement.
  - This also changes the statement count for PostgreSQL-style `$$` function bodies split under `snowflake` or `redshift`: `testdata/realworld/postgresql/07_admin_ops.sql` now splits into 46 statements under those dialects, as under `postgresql`, instead of 47, because `CREATE FUNCTION touch() ... AS $$ BEGIN ...; END; $$ LANGUAGE plpgsql` is no longer cut after `END`.
- Add `gosqlx.SplitScript`, which returns statements together with the client directive lines (`GO`, `DELIMITER`, a lone `/`) in script order.
- `gosqlx format` keeps a MySQL/MariaDB executable comment that directly follows a statement keyword (`SELECT /*! SQL_NO_CACHE */ * FROM t`, `INSERT /*!50000 IGNORE */ INTO ...`) verbatim in place, as it already does for optimizer hints, instead of refusing the file. An executable comment anywhere else inside a statement is still refused with a clear error rather than moved or dropped.
- In a `DELIMITER` script, a statement that ends in a `--` or `#` comment gets its terminator on the next line, so the terminator is never swallowed by the comment.
- In `DELIMITER` scripts the body of a `CREATE PROCEDURE`, `FUNCTION` or `TRIGGER` that GoSQLX keeps as opaque text keeps its source layout (#1049). Backtick-quoted MySQL names (``DESCRIBE `my tbl` ``) are still refused, because the formatter cannot yet preserve MySQL backtick quoting; the command fails with a clear error instead of emitting changed SQL.
- `SplitStatements` for Snowflake and Redshift recognises only the bare `$$ ... $$` quote, so a `$` inside an identifier (`a$b$c`) or a `$tag$` does not open a quote.
- L009 (aliasing consistency) in the library linter (`gosqlx.Lint`, `linter.Linter`, MCP `lint_sql`, WASM `gosqlxLint`) now reports the position of the `SELECT` keyword of the query whose tables mix aliased and unaliased names, including a nested query, instead of line 1, column 1. For example, a TPC-H query 7 file with a leading comment now reports L009 at `9:9`, the inner `SELECT`, not at the comment on line 1. The message and the number of findings are unchanged.
- Lint keyword case (L007) and `lint --auto-fix` now work on the token stream instead of raw text, so they no longer flag or rewrite text that is not a keyword.
  - Comments, string literals and `$$` bodies, quoted identifiers (`` `group` ``, `"select"`, `[where]`, BigQuery `` `p.d.table` ``), bind names (`:offset`, `@rows`), qualified names (`t.rows`), aliases after `AS`, and non-reserved words used as columns (`SELECT table, partition, rows FROM system.parts`) are left untouched. `select `id`, `group` from `order`` in MariaDB becomes ``SELECT `id`, `group` FROM `order` ``.
  - In ClickHouse, whose function and column names are case-sensitive, `range(...)`, `nullIf(...)`, `left(...)` and `cast(...)` are never rewritten.
  - The fixed SQL parses to the same tree apart from keyword case, and fixing twice changes nothing.
- Library, WASM and MCP lint findings of the AST rules now carry the position of the flagged construct instead of `0:0` or a hard-coded `1:1`: L013 and L014 (the `DROP`/`TRUNCATE` keyword), L015 (the `INTO OUTFILE` text), L016 (the `*`), L017 and L023-L030 (the `SELECT`, join, `UNION`, `EXISTS` or table name). Every `SELECT` the parser builds, including CTE bodies, set-operation branches and subqueries, now records its own position (`ast.SelectStatement.Pos`); `ast.DropStatement`, `ast.TruncateStatement`, `ast.SetOperation` and `ast.ExistsExpression` gained a `Pos` field.
- L013 now also reports `DROP SCHEMA`, `DROP SEQUENCE`, `DROP DOMAIN` and `DROP FUNCTION` without `IF EXISTS` (for example `DROP SCHEMA s;`).
- L017 judges only the query a statement itself runs. It no longer fires on CTE bodies, `UNION` branches or `IN`/`EXISTS`/scalar subqueries (derived tables in `FROM` are still judged); `WITH c AS (SELECT a FROM x) SELECT a FROM c WHERE a = 1` is clean.
- L009 treats a table function without an alias (`CROSS JOIN UNNEST(arr)`, `FROM t, generate_series(1, 3)`) as no table at all, so it no longer reports "Some tables have aliases while others don't".
- L006 checks only the SELECT lists of parsed queries and ends a list at its first `FROM`/`INTO`/`;` token. It no longer fires on `SELECT ... INTO v` inside PL/SQL function bodies, `$$` procedure bodies or on the lines of the statement that follows a one-line `SELECT`.
- L007 and `lint --auto-fix` in ClickHouse no longer rewrite non-reserved words used as plain columns (`SELECT offset, values, set, end, left FROM t ORDER BY offset`), engine names after `ENGINE =` (`Join`, `Set`) or index types after `TYPE` (`set(100)`). A column alias spelled `table` (`AS table`) is also left alone in every dialect. L013 messages keep the quoting of the dropped name and list every name of `DROP SCHEMA x, y`. L006 now also checks a parenthesised top-level `(SELECT ...)`.
- Fix LSP protocol correctness.
  - A request over the rate limit is answered with a JSON-RPC `RequestCancelled` error, also when its JSON is malformed. Notifications still count toward the limit and are dropped above it, as before.
  - Diagnostic, symbol and code-action columns are UTF-16 code units rather than byte offsets, so `SELECT '😀' x y FROM t` underlines `y`.
  - The `Content-Length` header name is matched case-insensitively (`content-length: 42` works).
  - A negative hover, completion or signature-help position returns an empty result instead of a `-32603` internal error.
  - The server negotiates `positionEncoding` (LSP 3.17): when the client offers `utf-8` in `general.positionEncodings`, every `Position.Character` is a UTF-8 byte offset; otherwise UTF-16 code units, the protocol default.
  - An unknown `dialect` in `initializationOptions` or `workspace/didChangeConfiguration` shows a `window/showMessage` warning listing the valid dialects and falls back to `generic`. The warning is shown when the configured value changes, not again for a client that re-sends the same value. Names are resolved case-insensitively with aliases (`mssql`, `pg`, ...) by `keywords.ResolveDialect`, the same resolver used by every surface.
- `ExtractTables`, `ExtractColumns`, `ExtractFunctions` and `ExtractMetadata` are more accurate. `ExtractTables` now reports the tables of MERGE, `CREATE INDEX`, `ALTER`, `DROP` and `TRUNCATE` statements, REPLACE, Oracle `INSERT ALL`/`INSERT FIRST` and ClickHouse `ALTER ... UPDATE`/`DELETE`. CTE names are no longer reported as tables. Table functions (`generate_series`, `json_each`, `FLATTEN`, `TABLE()`, `GENERATOR`, `remote`, `cluster`, `s3`, `JSON_TABLE`, `UNNEST`) are reported as functions, not tables.
- `ExtractColumns` no longer reports keywords as columns: niladic functions such as `CURRENT_TIMESTAMP` and `SYSDATE`, `ROWNUM`, `LEVEL`, `NEXTVAL`, date parts, lambda parameters, `ORDER BY ALL`, tuple indexes and `ENGINE` arguments. `ExtractFunctions` now finds functions in `QUALIFY`, `JOIN ... ON`, `ARRAY JOIN`, `SELECT * REPLACE`, `WITH FILL`, `LIMIT BY` and `PREWHERE`. A qualified name is reported as written (`public.t`).
- The CLI analyzer no longer reports `JOIN_WITHOUT_CONDITION` or `CARTESIAN_PRODUCT` for `NATURAL` and `USING` joins, treats `JSON_TABLE` as a lateral source, and no longer reports `DELETE_WITHOUT_WHERE` for `DELETE HISTORY`.

A non-recursive CTE whose body is a plain SELECT that names its own name reads the base table of that name (`WITH o AS (SELECT * FROM o) SELECT * FROM o` reports table `o`); only a set-operation body can recurse without `RECURSIVE`. T-SQL `CONVERT(INT, x)` and `TRY_CONVERT(DATE, y)` no longer report the type keyword as a column.
- Oracle PL/SQL bodies are kept whole by the statement scanner, so these valid inputs now parse, validate and format instead of failing with "expected statement, got END":
  - An anonymous block whose first word after `BEGIN` is a long or digit-bearing name, such as `BEGIN dbms_redefinition.f(1); END;`. Only names of 16 bytes or fewer were recognised, so the `;` ended the statement early. This block-opener rule applies to the Oracle dialect only; other dialects keep their statement boundaries unchanged.
  - Compound triggers: `CREATE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT; END trg;`, including `BEFORE`/`AFTER` `STATEMENT`/`EACH ROW` and `INSTEAD OF EACH ROW` timing-point sections.
  - `CREATE TYPE BODY` with `MEMBER`, `STATIC`, `MAP`, `ORDER` and `CONSTRUCTOR` subprograms (including `RETURN SELF AS RESULT`).
  - `WITH FUNCTION` / `WITH PROCEDURE` declarations before the query: `WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual`. The declaration text is kept verbatim in the new `ast.WithClause.Declarations` field and the query part is parsed normally.
- `WITH function AS (SELECT ...)` and `WITH procedure AS (...)` keep parsing on Oracle: `FUNCTION` and `PROCEDURE` start a declaration only when a routine name follows, not `AS` or `(`.
- `gosqlx.SplitStatements` (used by `ParseReaderMultiple` and the CLI validator fallback) now keeps compound triggers, `CREATE TYPE BODY` and `WITH FUNCTION` whole, in step with the parser.
- `transpile --from oracle` to any other dialect fails with an error for `WITH FUNCTION` / `WITH PROCEDURE` instead of emitting the PL/SQL declarations unchanged.
- These bodies are kept verbatim and not checked. `validate` reports anonymous blocks, compound triggers and `CREATE TYPE BODY` as `Valid SQL (N statement(s) contain procedural code that was not fully checked: ...)` and `validate --strict` fails on them (see the validate-unchecked entry). `WITH FUNCTION` / `WITH PROCEDURE` declarations are reported the same way (kind `WITH FUNCTION` or `WITH PROCEDURE`, at the `WITH` keyword), and `--strict` fails on them.
- Oracle output (`format --dialect oracle`, `Transpile`/`gosqlx transpile --to oracle`) no longer writes `AS` before the alias that follows a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` clause. Oracle rejects `AS` before any table alias (ORA-03048), so `SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p` used to be formatted as `... ) AS p`, which Oracle rejected. An alias that would start a clause (`pivot`, `unpivot`, `qualify`) is written as its delimited upper-case spelling, for example `"PIVOT"`, which names the same alias in Oracle. Other dialects keep `AS`. Two golden transpile cells change only for this (`mssql/12_unpivot.sql` and `realworld/snowflake/08_pivot_match.sql` to Oracle), and two cells that also change for `FROM DUAL` (`realworld/mysql/05_dialect_specific.sql`, `realworld/sqlserver/02_reporting.sql`) contain such aliases.
- `gosqlx parse` reads stdin as written instead of trimming leading and trailing whitespace first, so error positions for piped input are those of the input itself, as for a file. An error at the end of the input is reported at its true end: `printf 'SELECT a FROM t WHERE\n\n\n' | gosqlx parse` reports `line 4, column 1` (it said `line 1, column 22`), and leading blank lines and indentation now count (`printf '\n  SELECT a FROM t WHERE b = )\n'` reports `line 2, column 29`, not `line 1, column 27`). `format` and `validate` already worked this way; `analyze` follows the same rule (see the surface-consistency entry).
- The SQL injection scanner (`security.Scanner.ScanSQL` and `Scan`, the `gosqlx` CLI `analyze`/`lint` security checks and the MCP security tool) now reads SQL as tokens and constant-folds predicates instead of matching regular expressions, which removes false positives and closes false negatives. Every finding now carries `Line` and `Column`.
  - No longer reported: `SET col = col + 1` and `ON DUPLICATE KEY UPDATE v = v + 1` (a self-referencing assignment is not a tautology), `1=1` after `WHERE ... AND` or inside a Prisma `(... AND 1=1)` guard or a `JOIN ... ON 1=1`, a comparison with a function call such as `object_id = OBJECT_ID('dbo.t')`, a plain `UNION` or `UNION ALL` (including recursive CTEs), reads of `information_schema`, `pg_catalog` or `sqlite_master`, a comment after a complete statement (`SELECT 1; -- note`), `;` inside a string, comment, `BEGIN ... END` body, trigger or procedure, and ClickHouse `s3('https://...')`, `url('...')` or `remote('host:9000', db.t)` with a literal first argument.
  - Now reported: `OR 2>1`, `OR TRUE`, `OR 'x' LIKE 'x'`, `OR 1 BETWEEN 0 AND 2`, `OR 1 IN (1)`; stacked `CREATE ROLE`, `COPY ... TO PROGRAM`, `SYSTEM`, `UNLOAD`, `EXPORT DATA`, `ATTACH` and `PRAGMA`; `pg_read_file`, `pg_ls_dir`, `lo_import`, `lo_export`, `load_extension`; error-based `EXTRACTVALUE` and `UPDATEXML`; blind `ASCII(SUBSTRING((SELECT ...)))` comparisons; and `Scan` (the AST path) now reports stacked queries, which it never did.
  - `Scan` and `ScanSQL` agree on these rules (covered by `TestConstantFoldingAgreement`), including for a `UNION` whose right branch selects `@@version`, `NULL` padding or a system catalog.
  - Cost: `ScanSQL` reads a text under extra lexical interpretations (backslash escapes, `#` and `--` comments, a fragment starting inside a string) only when the text contains the characters that make them differ, and skips the text analysis when a literal prefilter finds nothing it could report. A long script of plain queries (`SELECT ...;` repeated) is screened by a byte scan of the word after each `;` and is not lexed unless one of them can start a reported statement. A clean one-line query takes about 0.33 us instead of 1.4 us with the same single allocation, real-world scripts take 10% to 30% less time, and a stacked script of plain queries (4 KB to 1 MB) runs within 3% of `main` and allocates once. `Scan` (the AST path) does more work than before (constant folding, stacked statements): a simple query takes about 0.2 us instead of 0.13 us.
  - `gosqlx analyze` and `lint` merge the `ScanSQL` and `Scan` results with the raw-text positions first (they point at the offending token) and keep duplicates only up to the count the first path reported, so identical findings at different locations are no longer collapsed into one.
- A SQLite free-form (multi-word) column type now takes only numeric size arguments, `(n)` or `(n, m)`, as SQLite's grammar does. Text such as MySQL `ALTER TABLE t ADD FULLTEXT INDEX ft_title (title)` or MariaDB `PERIOD FOR SYSTEM_TIME(a, b)` is no longer read as a column with a type like `INDEX ft_title (title)`, so it is rejected in the SQLite dialect again, and transpiling it to SQLite fails closed instead of emitting SQL that SQLite rejects.
- The tokenizer no longer emits two EOF tokens for input that ends in a comment (`SELECT 1 -- done`, `SELECT 1 /* c */`, MySQL `# c`, or a MySQL/MariaDB executable comment such as `/*! SET x=1 */`). The token stream now always ends with exactly one EOF token, at the end of the input. Code that counted tokens or looked for the first EOF sees one fewer token for such input.
- Transpile to Oracle writes a bare `OFFSET n` (no `LIMIT` or `FETCH`) as `OFFSET n ROWS` (`OFFSET 1 ROW` for one row), as the SQL Server target already does. Oracle rejects `OFFSET n` without `ROWS` (ORA-02000). This covers SELECT, subqueries, CTE bodies and set-operation tails, for example PostgreSQL `SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 OFFSET 2` or SQLite `LIMIT -1 OFFSET 5`. `LIMIT n OFFSET m` still becomes `OFFSET m ROWS FETCH FIRST n ROWS ONLY`. Checked on Oracle 23ai.
- Transpile to ClickHouse now fails with `*transpiler.UnsupportedConstructError` for these constructs, which ClickHouse rejects with Code 62 (checked on ClickHouse 26.11). It used to emit them.
  - An auto-increment column, in any source spelling: MySQL and MariaDB `AUTO_INCREMENT` (including `INT UNSIGNED AUTO_INCREMENT`, which the `UNSIGNED` refusal used to hide), SQLite and Snowflake `AUTOINCREMENT`, T-SQL `IDENTITY`, the standard `GENERATED ... AS IDENTITY` (PostgreSQL, Oracle) and the PostgreSQL `SERIAL` types (`SERIAL`, `SMALLSERIAL`, `BIGSERIAL`, `SERIAL2/4/8`; ClickHouse rejects these with Code 50). A computed column (`GENERATED ALWAYS AS (expr)`) is not affected.
  - A table or object name with three or more parts (`db.schema.table`, T-SQL `db..t`) in `FROM`, `JOIN`, subqueries, `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE`, `CREATE VIEW`, `DROP` and `TRUNCATE`. ClickHouse names have at most two parts (`database.table`). Three-part column references (`db.t.col`) are still carried over.
  - An ordered-set aggregate with `WITHIN GROUP (ORDER BY ...)`, such as `PERCENTILE_CONT`, `MODE` or `LISTAGG`.
  - ClickHouse to ClickHouse output is unchanged, and the ClickHouse parser still accepts these forms.
- A label inside a SQL Server `BEGIN...END` or TRY...CATCH block is no longer formatted with a stray `;`. `FormatWithDialect("BEGIN lbl: SELECT 1; GOTO lbl; END", ..., DialectSQLServer)` now returns `BEGIN lbl: SELECT 1; GOTO lbl; END` instead of `BEGIN lbl:; SELECT 1; GOTO lbl; END`, which declared an empty statement after the label. Labels inside blocks are now `*ast.LabelStatement` nodes (#861).
- T-SQL `COMMIT | ROLLBACK | BEGIN TRAN[SACTION]` followed by a `GO` line no longer takes `GO` as the transaction name, which failed with E2004 "GO batch separator inside a statement" in `gosqlx parse`, `ParseWithDialect`, the C binding and Python while `validate` accepted it. `testdata/realworld/sqlserver/11_batches_no_semicolons.sql` now parses everywhere.
- An `INSERT`, `UPDATE` or `DELETE` that follows a `WITH` clause now records the position of its own keyword (`ast.InsertStatement.Pos`, `ast.UpdateStatement.Pos`, `ast.DeleteStatement.Pos`), as it does without `WITH` and as a `SELECT` after `WITH` already does. Before it was `0:0`, so L011 and L012 reported `WITH c AS (...) UPDATE t SET a = 1` at `1:1` instead of at `UPDATE`, and transpile refusals of such a statement (for example `ON CONFLICT`) carried no position. The JSON AST output shows the new position.
- SQL Server: `::` always selects a static member of a type, as SQL Server reads it; T-SQL has no `::` cast (#1045). The name before `::` is a type of one or two parts, bare, bracketed or quoted, even when a column of that name is in scope: SQL Server reports error 243 ("Type t.x is not a defined system type") for `t.x::Foo(1)`. So `x::Foo(1)`, `[MyType]::Parse('x')`, `s.MyType::Parse('x')`, `[s].[T]::M`, `t.x::Foo(-1)`, `x::int`, `x::varchar(10)` and `x::NUMERIC(10, -2)` are each an `ast.StaticMemberExpression` (`Property` when written without parentheses), and `SQL()` and `format` write them back as written. #1054 kept a column receiver as a cast and only took CLR system types and `dbo` or `sys` types as receivers; that is replaced. Arguments are expressions, so `t.x::Foo(-1)`, `x::Foo('a')` and `[x]::Foo(a + 1)` now parse.
- SQL Server: `::` forms that SQL Server rejects but earlier releases accepted still parse, also as static members written back unchanged: a literal, variable, parenthesized value, call or another `::` before `::` (`'a'::int`, `@v::int`, `(x + 1)::int`, `x::int::varchar(10)`), a three-part name (`db.s.T::M`) PostgreSQL multi-word type spellings (`x::double precision`, `x::character varying(10)`, `x::timestamp with time zone`, `x::bit varying(5)`, `x::timestamp(6) with time zone`), a schema-qualified or three-part name after `::` or before it (`x::public.mood`, `x.y.z::int`), a second static call (`x::Foo(1)::Bar(2)`), and an operator or clause after the member (`x::int IN (1, 2)`, `x::int BETWEEN 1 AND 2`, `x::int || 'a'`, `x::text COLLATE "C"`, `x::jsonb ->> 'a'`). `x::text[]` still parses as SQL Server and earlier releases read it, with `[]` as an empty alias. On those left sides the member takes only what earlier releases took, so `'geography'::Point(1, -2, 4326)` and `db.s.T::M(-1)` stay rejected.
- SQL Server: a member named like a built-in type with other arguments, such as `geography::varchar(-1)` or `t.x::varchar(-1)`, parses. It used to be rendered as `CAST(geography AS varchar(-1))`, which does not parse.
- SQL Server: `*` and `t.*` are rejected as arguments of a static member or method call (`geography::Point(*)`, `dbo.T::M(t.*)`, `@g.STDistance(*)`), as SQL Server does (error 102). v1.18 rejected them too. `[*]` (a column name), `COUNT(*)` and `x.value(*)` are unchanged.
- SQL Server: a trailing comma is rejected in a static member call and in a method call on a call result or variable (`x::Foo(1,)`, `geography::Point(1,)`, `@g.STDistance(1,)`), as SQL Server does (error 102). v1.18 rejected them too; `(x).f(1,)`, which v1.18 accepted, still parses.
- SQL Server: `::` after a CLR property (`(x).Lat::Foo`, `geography::Point(1, 2, 4326).Lat::Foo`) is rejected, as SQL Server does (error 102).
- Transpile no longer prints two DDL forms that the parsers accept only for parity with v1.18 and that the target engine rejects; it fails with `*transpiler.UnsupportedConstructError` instead (#1041). v1.18.2 could not parse them, so it failed too.
  - Oracle `ALTER TABLE t SET UNUSED COLUMN c` and `SET UNUSED (c1, c2)` to PostgreSQL, MySQL, MariaDB, SQL Server, SQLite and ClickHouse. PostgreSQL and SQL Server reject it with a syntax error.
  - `CREATE TABLE c (id, v) AS SELECT ...` (a column list with `AS query`) to SQLite, which rejects it (SQLite 3.54). PostgreSQL and Oracle still get it.
  - Snowflake, BigQuery, Redshift and generic targets are not checked and still get both forms (#1044).
- `transpile` from ClickHouse writes a reference to a select-list alias as the aliased expression (#1042). ClickHouse reads the alias name as the alias across the whole `SELECT`; PostgreSQL, MySQL, MariaDB, SQLite, SQL Server and Oracle read a column there, or report an unknown column. v1.18.2 copied the reference.
  - This covers the select list, `WHERE`, `JOIN ... ON`, `GROUP BY` keys and expressions, `HAVING`, `QUALIFY`, window specs, `ORDER BY` expressions and `DISTINCT ON` expressions. For example, `SELECT abs(x - 7) AS x ... WHERE x = 1` becomes `WHERE abs(x - 7) = 1`, and `SELECT a + 1 AS k, k * 2 AS m` becomes `(a + 1) * 2 AS m`.
  - A bare `GROUP BY` key is written as the expression too, also inside `ROLLUP(...)` and with `WITH ROLLUP`: `SELECT b AS a ... GROUP BY a` becomes `GROUP BY b`, because the other engines read a `GROUP BY` name as a table column first.
  - A bare `ORDER BY` or `DISTINCT ON` key stays, since every engine reads the alias there (PostgreSQL reads a `DISTINCT ON` key as in `ORDER BY`). A name given twice to the same expression (`n + 1 AS x, n + 1 AS x`), which ClickHouse accepts, is resolved like one alias. A name inside its own alias expression and a qualified name stay columns, and subqueries keep their own names.
  - Checked on ClickHouse against PostgreSQL 17, MySQL 8.4, MariaDB 11, SQLite, SQL Server and Oracle 23ai, with the same rows. References that cannot be written as the expression are refused (behavior changes).
- `fingerprint.Normalize` returns text that normalizes to itself in three more cases found by fuzzing. The normal form and the `v2:` fingerprint change for these inputs only, so a `v2:` value stored for one of them by an earlier release no longer matches the value computed now; all other inputs keep their values. To migrate, recompute stored fingerprints of statements that contain `@@` (SQL Server) or a quoted `CAST`, `TRY_CAST`, `SAFE_CAST`, `XMLATTRIBUTES` or `XMLFOREST` name, or compare both values while old keys age out:
  - SQL Server: a `@@N'...'` name holding invalid UTF-8 keeps its delimiters, like other quoted names, instead of being written bare (which the tokenizer rejects).
  - SQL Server: after `@@` written directly before a word (`@@ IS (1)`), the next token is spaced as after the name `@@IS`, which is how the normal form reads back.
  - A quoted function name that loses its quotes in the normal form, such as `"XMLATTRIBUTES"(... AS '')`, is normalized as that function, as it is when read back.
- Formatting no longer changes a query's fingerprint. For every statement in `testdata`, in each dialect that parses it, and with every layout, keyword case and indent option, the formatted SQL has the input's fingerprint, parses again and formats to itself. A new test checks this in `task check`.
  - Also fixed: a parenthesized last operand of a set operation lost its parentheses (`A UNION (B) ORDER BY 1`); backslashes in `OPENROWSET(BULK 'C:\data\file.csv', ...)` were doubled when parsed as PostgreSQL; SQL Server `@@global.x` was quoted; bare column names such as `hash` and `list` were written quoted.
- `gosqlx format`, `gosqlx.Format`/`FormatWithDialect` and `formatter.Formatter.Format` lay out procedural bodies on several lines without comments too (#1049). A procedure, function, trigger or block body that GoSQLX keeps as written used to keep its line breaks only when it held a comment; without one it was squeezed onto one line. It now keeps its source layout either way. The rule is by design: statements GoSQLX parses into typed nodes get the canonical layout, and text it keeps opaque keeps its source layout, because the formatter never re-flows text it did not parse. So typed SQL Server `BEGIN ... END` and `BEGIN TRY ... END CATCH` blocks are written one statement per line, indented, while an opaque body is written as it was. Compact output is unchanged.
- `gosqlx format --dialect sqlserver` and the library formatters keep the `;` after a `MERGE` that is the last statement or comes before `GO`, also when the `MERGE` ends an `IF`/`ELSE` or `WHILE` body or a `CREATE PROCEDURE` body without `BEGIN ... END` (#1049). SQL Server rejects a `MERGE` without it (error 10713).
- `gosqlx format --dialect mysql`/`mariadb` and the library formatters write a statement that holds a MySQL/MariaDB executable comment (`/*!50001 ... */`, `/*! ... */`, `/*M! ... */`) exactly as in the source, and format the other statements (#1049). Such input used to fail with "cannot preserve comment" when the comment sat between clauses. Other dialects treat `/*! ... */` as an ordinary comment, as before. In a `DELIMITER` script an executable comment that is a statement of its own keeps its terminator, and a space separates `*/` from a delimiter that starts with `/` (`*/ //`), which the `mysql` client would otherwise misread.
- MariaDB: `BEGIN NOT ATOMIC IF ... END IF; END` no longer breaks at the inner `END IF`; the parser and `SplitStatements` agree on where it ends.
- Oracle: a column without a type cannot be `PERSISTED` or `STORED`; `CREATE TABLE t (b AS (a * 2) PERSISTED)` is rejected under `oracle`, and transpiling the SQL Server form to Oracle is refused instead of emitting it.
- SQL Server and MariaDB: a column named `period` in `CREATE TABLE` (`CREATE TABLE t (a int, period int)`) parses again; only `PERIOD FOR` starts a period definition. v1.18.2 accepted it in SQL Server, and both engines accept it.
- BigQuery strings: `'\377'` and other octal escapes up to `\377` now read as the character U+00hh, and `'\000'` as one NUL character, as BigQuery reads them. `'\xe9'` parses too. Before, `'\377'` kept the backslash and `'\000'` read as NUL followed by `00`.
- BigQuery: a quote in a string kept inside a procedural statement is written back as `\'`. It used to be written `''`, which BigQuery does not read as a quote.
- MariaDB and BigQuery: `BEGIN` followed on the next line by a single statement with no `END` (a transaction start the previous lines did not close) parses again as `BEGIN` and that statement, as it did in v1.18.2; only an unclosed block that is not a transaction start is reported as one.
- `transpile` rewrites `GROUP BY a, b WITH ROLLUP` to `GROUP BY ROLLUP(a, b)` and `WITH CUBE` to `CUBE(a, b)` for PostgreSQL, Oracle, Snowflake, BigQuery and Redshift targets, which reject the `WITH` form (#1042). v1.18.2 refused it or (BigQuery, Redshift) copied it.
  - Both forms return the same rows, `NULL` subtotal rows included. Checked on PostgreSQL 17, Oracle 23ai, SQL Server, MySQL 8.4, MariaDB 11 and ClickHouse; Snowflake, BigQuery and Redshift from their documentation.
  - SQL Server, MySQL, MariaDB and ClickHouse run the `WITH` form, so it is copied unchanged for them (`WITH CUBE` is refused for MySQL and MariaDB, which have no cube).
  - The rewrite applies in every `SELECT` of the statement: subqueries, CTEs and set-operation branches. For Oracle a select-list alias key is rewritten too (`GROUP BY ROLLUP(x)`).
  - ClickHouse grouping forms are translated as well. From ClickHouse, subtotal rows can differ: ClickHouse writes the key type's default value instead of `NULL` for non-`Nullable` keys unless `group_by_use_nulls = 1` (CLI guide, known differences). To ClickHouse, the query gets `SETTINGS group_by_use_nulls = 1`.
  - For MariaDB, which has no `ROLLUP(...)`, a `GROUP BY` that is one `ROLLUP(a, b)` over single values, without `ORDER BY`, becomes `GROUP BY a, b WITH ROLLUP`. v1.18.2 copied `ROLLUP(...)`, which MariaDB rejects.
- `transpile` writes a row value `GROUP BY` key as its columns (`GROUP BY (a, b)` becomes `GROUP BY a, b`) for MySQL, MariaDB, SQLite, SQL Server, Snowflake, BigQuery and Redshift (#1042). The first four reject the row (errors 1241, "row value misused", 102); the last three do not document it. The columns group the same rows, `NULL`s included (checked on PostgreSQL 17, Oracle 23ai and MySQL 8.4). v1.18.2 copied the row.
- Transpiling `%` to Oracle writes `MOD(x, n)`, because Oracle rejects `%` (ORA-00911); the MySQL, MariaDB and ClickHouse `MOD` operator is translated the same way (found while checking #1051). The output used to keep `%`. A divisor that is not a non-zero integer literal becomes `NULLIF(n, 0)`, since Oracle's `MOD(x, 0)` returns `x` where the other engines return NULL or fail, and from SQLite both operands get `TRUNC()`, since SQLite converts them to integers. Checked on PostgreSQL, MySQL, MariaDB, SQL Server, ClickHouse and SQLite against Oracle 23ai: the results match for positive and negative integers and decimals.
- Modulo now transpiles in the other directions too (#1051). `MOD(x, n)` becomes `x % n` for SQL Server, which has no `MOD` function (error 195), with parentheses that keep the grouping (`2 * MOD(a, b)` is `2 * (a % b)`). ClickHouse `modulo(x, n)` becomes `x % n`, or `MOD(x, n)` for Oracle and BigQuery. `%` and the `MOD` operator become `MOD(x, n)` for BigQuery, which has no `%`. The MySQL, MariaDB and ClickHouse `MOD` operator (`a MOD b`) becomes `a % b` for the other targets, which reject it; it used to fail with a verify error. `MOD(x, n)` sent to Oracle from another dialect gets the same `NULLIF(n, 0)` divisor as `%`. These were copied unchanged before. Checked with negative integers and decimals on PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, ClickHouse and SQLite, apart from the cases below.
- Formatting with a dialect no longer rewrites `%` or `MOD` when another construct of the statement (such as PostgreSQL `^`) starts the dialect pass; modulo translation belongs to `transpile`, which knows the source dialect.
- From SQLite, `%` operands now get SQLite's integer conversion for every target, not only Oracle, in a form that keeps the operand's type, since SQLite's `%` gives an integer for integer operands and a real otherwise (`7 % 4 / 2` is `1`, `7.5 % 2 / 2` is `0.5`): `x - x % 1` for PostgreSQL, `TRUNCATE(x, 0)` for MySQL and MariaDB, `ROUND(x, 0, 1)` for SQL Server, `toInt64(x)` for ClickHouse, `TRUNC(x)` for Snowflake and Redshift and `TRUNC(CAST(x AS NUMERIC))` for BigQuery. SQLite truncates both operands (`-7.5 % 2` is `-1.0`); the output used to keep the fraction (`-1.5`). Integer literals and NULL are left alone. A string operand (`'12abc' % 5`, which SQLite reads as `12 % 5`) is refused, as is a PostgreSQL operand that is not safe to write twice (a subquery, `CASE` or a function such as `random()`).
- From Oracle, `MOD(x, n)` whose divisor is not a non-zero integer literal becomes `CASE WHEN n = 0 THEN x ELSE MOD(x, NULLIF(n, 0)) END` (`x % NULLIF(n, 0)` for SQL Server), because Oracle's `MOD(x, 0)` returns `x`. It used to give NULL or a division-by-zero error on the target. The guard writes `x` and `n` twice, so it is refused when either may give a different value each time or is a guard itself (a subquery, `CASE`, a nested guarded `MOD`, a window or aggregate call, or a function other than a few deterministic ones such as `ABS` and `NULLIF`); nested calls could otherwise double the output at each level.
- Known difference: ClickHouse computes `%` of a Decimal by an integer on the scaled value (`toDecimal64(7.5, 1) % 2` is `0.1`). Transpile cannot see column types, so ClickHouse Decimal modulo can give a different value on other targets.
- `transpile` carries bind parameters to the target's binding form (#1043):
  `?` becomes `$1..$n` for PostgreSQL and Redshift and `:1..:n` for Oracle;
  SQLite `?NNN` becomes `$NNN`; PostgreSQL `$n` becomes `?` for MySQL,
  MariaDB, SQLite and BigQuery and `:n` for Oracle when each is used once in
  order (SQLite gets `?n` otherwise); SQLite and BigQuery named parameters
  become `:name` for Oracle and `@name` for BigQuery; Oracle `:1..:n`, each
  used once in order, become `$1..$n` for PostgreSQL and Redshift and `?`
  for MySQL, MariaDB, BigQuery and Snowflake. Snowflake gets `?`, or
  `:n` when the order changes or a parameter repeats. Before, they were
  copied and the target either rejected them or bound different values.
- The Snowflake dialect parses `?` and `:N` bind parameters (qmark and
  numeric binding) where an operand starts, and translates them to other
  targets. This includes `IS DISTINCT FROM ?`, `LIKE ? ESCAPE ?`,
  `SUBSTRING(x FROM :1 FOR :2)`, `POSITION('a' IN ?)`, `TRIM(BOTH ? FROM x)`
  and `FETCH NEXT ? ROWS`. `a ? b`, `first ? 'a'` (a column named `first`),
  `v:a` and `a[:2]` read as before.
- MySQL, MariaDB and SQLite `LIMIT ?, ?` (also as the output of a
  translation) is written back as `LIMIT offset, count` instead of
  `LIMIT ? OFFSET ?`, which bound the two values the other way round, also by
  `format`, same-dialect `transpile` and `transpile --to generic`. Translations whose output would bind
  the parameters in a different order than the source (`LIMIT $1 OFFSET $2`
  for Oracle) are refused.
- Transpile writes MySQL `VALUES ROW(1), ROW(2)` as `VALUES (1), (2)` for every other target, including `INSERT ... VALUES ROW(...)`, where the target accepts a `VALUES` query in that position (see the `transpile-values-positions` entry), and keeps writing `ROW(...)` for MySQL from other sources. MariaDB 11.8 and MySQL 8.4 return the same rows for both spellings. Before, MySQL to MariaDB printed `ROW(...)`, which MariaDB rejects.
- Transpile keeps `x IN (VALUES (1), (2))` for MariaDB and MySQL (as `VALUES ROW(1), ROW(2)`) instead of refusing it. Both engines run it. It stays an error for Oracle and SQL Server.
- MariaDB and MySQL parse `SELECT (VALUES (1))` (MySQL: `SELECT (VALUES ROW(1))`) as a one-row subquery, as both engines do. MariaDB read it as the function `VALUES(1)`, so the output for MySQL returned NULL. In `ON DUPLICATE KEY UPDATE`, `(VALUES(col))` stays the function. So does an empty row, `(VALUES())`, which v1.18.2 accepted as the function and MariaDB rejects (ERROR 4141).
- `CREATE INDEX ... INVISIBLE` to MariaDB is written as `IGNORED`, and MariaDB `IGNORED` / `NOT IGNORED` to MySQL and Oracle as `INVISIBLE` / `VISIBLE`. Before, these were refused or failed at the target re-parse.
- A `WITH` clause before `MERGE` is accepted in the PostgreSQL (15+), SQL Server and generic dialects, which used to reject it with E2011 (#1049). `MergeStatement` has a new `With` field, and `SQL()`, the formatters, metadata extraction and the transpiler keep the clause. `WITH RECURSIVE` before `MERGE` stays rejected (PostgreSQL rejects it), and so does `WITH ... MERGE` in Oracle (ORA-00928) and in the other dialects. Transpiling it to a target that rejects it fails instead of dropping the clause.

### Security
- Build the `gosqlx-mcp` container image, the release binaries, the Python wheels, the Glama build and the website's WASM playground with Go 1.27.5, which carries upstream security fixes in `net/http`, `mime`, `mime/multipart` and `encoding/json`. Published images up to v1.18.1 were built with Go 1.26.9. The image builder is pinned by exact tag and multi-arch digest (`golang:1.27.5-alpine3.24`), and the container workflow fails if the built binary reports a different Go release than the Dockerfile names. The Glama build now verifies the Go tarball's SHA-256 before use.

## [1.18.2] - 2026-12-09 — SQL Server Procedural Parsing Fixes & Go 1.26.12 Builds

A patch release. SQL Server scripts that use cursors, `BREAK`, `CONTINUE`,
`GOTO` or labels now parse, with or without semicolons. The MCP container
image and the pygosqlx wheels are rebuilt with Go 1.26.12, which carries the
upstream `net/http` and MIME security fixes. The Go API is unchanged; no
migration is needed from v1.18.1.

### Fixed
- Fix SQL Server parsing of cursor OPEN, FETCH, CLOSE and DEALLOCATE statements, BREAK and CONTINUE, GOTO and label definitions, including scripts without semicolons.

### Security
- Build the `gosqlx-mcp` container image and the website's WASM playground with Go 1.26.12, which carries the upstream `net/http` and MIME security fixes; both previously used Go 1.26.9. The image builder is now pinned by exact tag and digest (`golang:1.26.12-alpine3.24`), and the container workflow fails if the built binary reports a different Go release than the Dockerfile names. Published images up to v1.18.1 were built with Go 1.26.9; v1.18.2 ships a rebuilt image.
- Build the pygosqlx wheels with Go 1.26.12 (previously Go 1.26.10), so the shared library they bundle carries the same `net/http` and MIME security fixes as the container image.
- Build the Glama MCP listing's server binary with Go 1.26.12 (previously Go 1.26.10) and verify the downloaded toolchain against its go.dev checksum (#1027).

## [1.18.1] - 2026-12-09 — New Logo, MCP Container Image & Security Hardening

A patch release. The Go library's API and behavior are unchanged; the one
library change aligns the tokenizer, parser and AST pools to their own cache
lines so unrelated code can no longer slow them down. Everything else ships
around the library: the project's new mark replaces the mascot logo on every
surface, the MCP server is published as a multi-arch image on
`ghcr.io/ajitpratap0/gosqlx-mcp`, the VS Code extension and website pick up
dependency security fixes, and CI security scanning now actually covers the
module. No migration is needed from v1.18.0.

### Added
- Replace the raster mascot logo with a flat SVG monogram everywhere the project shows a logo: the website header and footer (`currentColor`), favicons (`icon.svg`, PNG, ICO, touch and manifest icons), social cards, structured-data publisher logos, the README, the GitHub social preview, the VS Code extension icon and the Claude plugin icon.
  - The mark's geometry lives in one file (`website/src/components/brand/mark.json`); `npm run gen:brand` regenerates every asset from it and CI's `check:brand` fails if they drift.
  - The mascot now appears only on the 404 page; the unused mascot logo files are removed.
- The MCP server is published as a multi-arch container image, `ghcr.io/ajitpratap0/gosqlx-mcp` (linux/amd64 and linux/arm64), for each release after the release workflow's tests pass, with build-provenance and SBOM attestations. Run it with `docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/ajitpratap0/gosqlx-mcp` (HTTP) or `docker run -i --rm ghcr.io/ajitpratap0/gosqlx-mcp --stdio`.
  - The image listens on `0.0.0.0` by default (`GOSQLX_MCP_HOST`), so a published port works without extra flags.
  - `gosqlx-mcp` logs a warning at startup when it listens on a non-loopback address without `GOSQLX_MCP_AUTH_TOKEN`.

### Changed
- Keep ImgBot off generated images: `.imgbotconfig` ignores the brand assets, script-generated README images and SVG sources, and `npm run check:brand` fails if a generated asset is missing from that list. ImgBot runs monthly, and the Claude review workflow now skips every bot-authored PR rather than only Dependabot's.

### Performance
- Allocate the tokenizer, parser and AST pools on their own 128-byte cache
  lines, so an unrelated change elsewhere in a binary can no longer shift them
  onto a line boundary and slow every Get/Put by a few percent (#956).

### Fixed
- Fix four 404 links on the website changelog pages (v1.16.0 and v1.18.0). Repo-relative links in release notes now resolve to the matching docs page, or to the file on GitHub at that release tag, and CI rejects changelog links to paths that do not exist.
- Make browsers pick up the new tab icon: the website no longer hand-links `/icon.svg` and `/favicon.png` (the old mascot URL), so Next.js links `icon.svg`, `favicon.ico` and `apple-icon.png` with content hashes that change whenever the mark does.
- Make the README logo legible in every theme: it is now the dark tile with the green mark, the same as the favicon. The previous light and dark variants followed the operating system's colour scheme rather than GitHub's, so a dark-mode OS showed a near-white mark on GitHub's light page.

### Security
- CI: the perf-gate workflow no longer uses the Go cache, so a manually dispatched run on an arbitrary revision cannot poison the cache that default-branch runs restore (CodeQL `actions/cache-poisoning`).
- CI: the Python test and release workflows install their tools from hash-pinned requirement files (OpenSSF Scorecard Pinned-Dependencies).
- CI: the gosec job now actually scans the module. The previous gosec v2.21.4 could not load the Go 1.26 module and silently analyzed 0 files; v2.30.0 analyzes all files and passes at the existing severity and confidence thresholds. Findings in developer tooling (benchmark harnesses, generators, golden-file helpers) and four intentional sites are annotated with `#nosec` and a reason; no scan rules, directories or thresholds were relaxed.
- Website and VS Code extension: update locked `cross-spawn` to 7.1.2 (GHSA-ghv9-86vm-4v8m), `terser` past GHSA-6jpm-p5cq-9q44, and the website's `minimatch` to 11.0.10 (GHSA-3924-r96c-gp9w).
- Updated the VS Code extension's development tooling to eliminate outdated transitive `glob` copies. The extension uses ESLint flat config and the built-in Node test runner; its runtime dependencies are unchanged.
- VS Code extension: raise the `vscode-languageclient` minimatch override to
  11.0.9 or later, replacing the bundled minimatch 11.0.3 affected by
  CVE-2026-140006, CVE-2026-140007 and CVE-2026-140008 (one high, two
  medium; fixed in 11.0.8).

## [1.18.0] - 2026-11-28 — Performance Overhaul, Fingerprint v2 & Parser Fixes

Covers everything merged since v1.17.0, mostly the November 2026 performance
overhaul: an allocation-light tokenizer, parser and AST, pooled linting and
scanning, a single-pass dialect detector, a token-stream query fingerprint
(version 2) and a CI perf gate that measures every change across randomized
code layouts. It also fixes parser gaps users hit in real queries: `INSERT`
target aliases, locking clauses before `LIMIT`, `CREATE OR REPLACE FUNCTION`
without a dialect, and table functions and `<->` in the dialect-free parser.
Measured against v1.17.0 on the same machine (Apple M4, Go 1.27, 5 interleaved
rounds, 290 benchmarks common to both releases), time per operation is 24%
lower on geometric mean and no benchmark is more than 5% slower. Highlights:
parsing 21-28% faster on the baseline queries, `gosqlx.Lint` 58-62% faster
with 73-77% fewer allocations, `ScanSQL` 80% faster, and fingerprinting a
join query 58% faster with 1 allocation instead of 84.
The release is source-compatible: exported Go signatures are unchanged apart
from additions. Three contracts change (fingerprint format, pool statistics,
linter rule resource lifetime) and the Claude Code plugin drops its
`GOSQLX_MCP_URL` override, so read **Breaking Changes**, **Behavior changes**
and [docs/MIGRATION.md](docs/MIGRATION.md) before upgrading.

### Breaking Changes
- **Claude Code plugin (`plugins/gosqlx`)**: the `GOSQLX_MCP_URL` environment
  override is removed; the plugin always points at `https://mcp.gosqlx.dev/mcp`,
  as Anthropic's plugin directory requires literal server URLs.
  - **Migration:** to use a local or self-hosted server, add `gosqlx-mcp` as
    its own MCP server in your Claude Code configuration (see the plugin README)
    instead of setting `GOSQLX_MCP_URL`.
- **Pool statistics [W1-07]**: Get/Put operations are counted only while metrics are enabled. While disabled, `metrics.GetPoolStats` returns zero values for the three standard pools and omits custom pools. Counts collected earlier remain available when metrics are enabled again. The `gosqlx stats` command never enables metrics, so a fresh process prints zeros (as it effectively did before); call `metrics.Enable()` before the work you want counted.
  - **Migration:** Call `metrics.Enable()` before the workload to be measured, for example at process start. Tests asserting pool balance through `GetPoolStats` deltas should enable metrics first and restore the previous state in cleanup. Counts are not retroactive.
- **Version-2 query normalisation [W5-08]**: `fingerprint.Normalize`,
  `fingerprint.Fingerprint`, `gosqlx.Normalize` and `gosqlx.Fingerprint` now
  use the token-stream normal form. Fingerprints are `"v2:"` plus 64 lowercase
  hex characters (67 bytes); storage limited to `CHAR(64)` must be widened.
  Normalized text upper-cases keywords, drops alias
  `AS`, join `INNER`/`OUTER` and default `ASC`, redacts LIMIT/OFFSET, FETCH/TOP,
  typed literals and utility-statement literals, and collapses repeated normalized
  IN-list elements and VALUES rows, including question-mark placeholders.
  Keyword name parts next to a dot retain their source case, including `ASC`;
  other `ASC` tokens are dropped. With `Options.Dialect` set to `mysql`,
  `mariadb` or `bigquery`, double-quoted tokens follow the string-literal rules,
  including redaction and existing literal-alias exceptions. This deliberately
  coarsens MySQL/MariaDB `ANSI_QUOTES` identifiers. Default and `postgresql`
  dialects retain double-quoted identifier handling; legacy mode is unchanged.
  Session variables retain their spelling: `@@version` and `@@session.sql_mode`
  render without a space after `@@`.
  Tokenizable SQL with invalid syntax is accepted; call `gosqlx.Validate` first
  when syntax validation is required. Normalized text is a grouping key, not
  guaranteed to be parseable SQL. Parser limitations include implicit aliases
  without `AS` in RETURNING, projections, subqueries and view queries, redacted
  `SRID ?` values and transaction batches without statement separators.
  `AS` is retained in XMLATTRIBUTES and XMLFOREST.
  Grouping also differs for cast spelling,
  `IS TRUE` versus `IS FALSE`, quoted keyword names, clause order, redundant
  parentheses and content omitted by the legacy formatter. Version 2 also
  preserves the source case of bare identifier tokens in contextual grammar
  positions that the legacy formatter upper-cases: `SHOW server_version` and
  `SHOW SERVER_VERSION`, for example, produce different version-2 fingerprints
  but the same legacy fingerprint.
  - **Migration:** widen fingerprint columns to at least 67 bytes. Reproduce
    stored v1.17 fingerprints exactly with
    `fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeLegacy})`
    and use `fingerprint.VersionOf` to tell versions apart. Recompute stored
    values, or key on both versions while migrating.
- **Linter rule resource lifetime**: `LintString` and all convenience wrappers
  now release the parsed AST and recycle token storage after checking every rule
  set, including custom, configured, subset and empty sets. AST nodes,
  `Context.Nodes()` slices/elements, token slices/elements and `Word` pointers
  are borrowed only during each `Rule.Check`. Retaining them through a saved
  context, visitor, closure, background goroutine or state later used by `Fix`
  is no longer supported; Go signatures and violation outputs are unchanged.
  - **Migration:** materialize strings such as `tok.Token.Value` or
    `tok.Token.Word.Value` (after a nil check), scalars and value locations
    during `Check`, or make independently owned deep copies. Shallow token or
    slice copies can retain pooled pointers. Join all goroutines using borrowed
    resources before `Check` returns. Have `Fix` use its SQL argument and
    materialized violations instead of references saved by `Check`.

### Added
- `pkg/formatter`: width-scaling regression guard for `BenchmarkRenderScale/wide` (exact output, time ratio and bytes per output byte over compact/lower/readable/semicolon/postgresql modes); test-only, no behaviour change (#958, W5-13).
- **Benchmark and perf-gate infrastructure (performance overhaul, wave 0)**:
  pull requests are now judged by interleaved A/B measurements instead of
  absolute numbers. No library behaviour changes apart from #901 (see Fixed). The pieces, by PR:
  - Corpus and behaviour guards: the benchmark corpus manifest and
    `internal/benchcorpus` loader (#895); behaviour goldens (token, parse,
    format, lint, scan and transpile hashes) over every corpus and dialect
    (#915); wall-clock test assertions replaced with ratio and count checks
    (#899); ClickHouse/Snowflake lambda bodies and `U&` in dialects without
    `&` fixed so the goldens could be pinned (#901).
  - Benchmark matrix: tokenizer and parse stages (#913), server shapes with
    `AllocsPerRun` budgets, a stack-depth test and a frame-size script (#909),
    high-level, render and transform (#911), transpile with a prefilter
    differential test (#912), interop benchmarks and a binary-size budget
    (#908), and lint, security and LSP (#910).
  - Competitor harness: new pure-Go peers (dolthub/vitess, rqlite/sql,
    AfterShip/clickhouse-sql-parser, auxten/postgresql-parser), ORM-style
    queries, lexer, render, normalize, fresh-goroutine, parallel and
    per-dialect cells with checked-in common-accept sets, and a schema v2
    results file that keeps every v1 field (#914).
  - Gate: an interleaved A/B workflow in shadow mode (`GOGC=off`, `-cpu 1`,
    ABBA rounds, benchstat at alpha 0.01, A/A noise control; `allocs/op`, `B/op`
    and instruction-count gates) with `task bench:ab` and `task bench:gate`
    (#916).
  - Baselines and docs (#917): per-architecture
    `benchmarks/baselines/{amd64,arm64}.json` holding trend-only ns/op and gated
    B/op and allocs/op, checked or regenerated with `task bench:baseline` and
    `task bench:baseline:update` (local-only until W0-13 wires the check into
    `perf-gate.yml`; CI currently gates allocs/op and B/op relatively via the
    A/B gate); new `task bench:matrix` and `task pgo:refresh`;
    `docs/PERFORMANCE_METHODOLOGY.md` (method, how to run an A/B, how the gate
    decides, claims policy). `performance_baselines.json` and
    `TestPerformanceRegression` are now documented as a smoke test only, and
    its never-enforced `TokenizationThroughput` and `EndToEndSustained` entries
    are removed.
  - Gate: code-layout randomization. Each arm is now 20 test binaries linked
    with `-ldflags=-randlayout=<seed>` (base and head share seeds), one per
    round, and time is judged by an exact Mann-Whitney U over the per-layout
    medians with Benjamini-Hochberg false-discovery control at 0.01 across
    the suite. Changes that only move code (padding a struct, one extra
    linker-emitted function) no longer read as regressions on some runner
    CPUs. The A/A control is now A/A': the base revision under a disjoint
    seed set, which measures the layout variance. The report names the
    runner CPU and each benchmark's layout spread. Defaults are now 20 rounds
    of 100ms (`-k`/`LAYOUTS` sets the layout count, `-k 0` turns it off).
    A noisy A/A' re-links every arm with fresh seeds before its one re-run.
    The report lists the benchmarks with under 80% estimated power to catch
    a lone +5% slowdown, and warns when the layout count cannot reach the
    Benjamini-Hochberg level at all (matrix mode). Gate timeouts were raised to
    35 minutes for the step (40 after W0-16, below) and 45 for the job
    (worst case measured at 21.7 minutes on an EPYC 7763).
- **Parser**: the PostgreSQL distance operator `<->` now parses when no dialect is set, in every clause position (`WHERE a <-> b`, `ORDER BY a <-> b`, the select list, `GROUP BY`). PostgreSQL already accepted it; the named dialects, including `generic`, still reject it.
- **Parser**: with no dialect, `generic` or `postgresql`, SELECT now accepts a limit clause after the locking clause, the PostgreSQL order `SELECT ... ORDER BY x FOR UPDATE SKIP LOCKED LIMIT n`. After `FOR UPDATE` each of `LIMIT` / `OFFSET` / `FETCH FIRST` may appear at most once, in any order; `OFFSET` combines with either, but `LIMIT` and `FETCH` are mutually exclusive, and a limit-clause token on both sides of the locking clause is invalid — all verified against libpg_query. The SQL-standard order `LIMIT ... FOR UPDATE` was already accepted; The other named dialects keep rejecting `FOR UPDATE ... LIMIT`: MySQL and MariaDB put `LIMIT` first, and SQLite, Snowflake, ClickHouse, SQL Server, Oracle, BigQuery and Redshift are unchanged. `SQL()` renders the clauses in canonical order, so `SELECT ... FOR UPDATE OFFSET 5 LIMIT 10` comes back as `LIMIT 10 OFFSET 5 FOR UPDATE` — valid and equivalent PostgreSQL.
- **Parser/AST**: INSERT now accepts the PostgreSQL target-table alias `INSERT INTO t AS u [(cols)] ...`. The alias is stored in `InsertStatement.Extras.TableAlias` (with `TableAliasQuote` for delimited identifiers, mirroring `TableNameQuote`) and rendered back by `SQL()` as `INSERT INTO t AS u`. Only the `AS` form is accepted — a bare alias without `AS` is invalid SQL for an INSERT target (real PostgreSQL rejects `INSERT INTO t u`), so `AS` in that position stays unambiguous across dialects. The MySQL row alias (`VALUES (...) AS r`) and the `INSERT ... SELECT ... FROM s AS x` source alias are unaffected. Verified against libpg_query: `INSERT INTO t AS u (a) VALUES (1)` parses, `INSERT INTO t u (a) VALUES (1)` does not.
- **Parser**: table-valued function calls in FROM (`SELECT * FROM generate_series(1, 3) AS t(x)`) now parse when no dialect is set or the `generic` dialect is selected. The other named dialects already accepted them. Malformed calls are still rejected in every dialect.
- **Perf gate**: adaptive layout counts size each benchmark to 80% estimated power
  for a lone +5% slowdown, using empirical-AUC Noether power instead of
  the MAD normal model. `-B` sets the extension budget, `-E` the deadline,
  and `-K` the per-arm cap; `-G` spends up to 600 seconds more by default.
  Raw files carry `suite-line:` labels; reports add K/power columns and
  list remaining Low power benchmarks with reasons, separate planned
  extensions from line warm-ups, show configured power targets and unknown
  estimates, and say when adaptive layouts were skipped because timings
  were not judged. Only primary time uses extra layouts; all other
  rules use stage-1 data. The perf step timeout rises from 35 to 40
  minutes; the job cap stays at 45 minutes. Library behaviour is
  unchanged. [W0-16]
- **Fingerprint modes and dialect options [W5-08]**: `fingerprint.Options`,
  `Mode`, `NormalizeWithOptions` and `FingerprintWithOptions` support
  token-stream and legacy normalisation with dialect selection in both modes;
  `VersionOf`, `Version`, `VersionPrefix` and `ErrEmpty` expose the version and
  empty-input contract. The `gosqlx` package adds no options
  entry points; import `pkg/fingerprint` for `ModeLegacy` (the v1.17 output and
  syntax-error contract) and dialect selection.
- `gosqlxParse(sql, dialect, version)` accepts version 1 for AST JSON v1 (`version`, `node_type`, zero-valued fields omitted); omitted versions keep the legacy indented output, which the gosqlx.dev playground still uses; the playground switches to version 1 in a later release. [W8-04]

### Changed
- **Release process**: add a post-tag benchmark refresh task and require claims to match the release tag.
- **Perf measurement methodology** (W0-15; benchmark tooling only, no library
  behaviour change):
  - Every `GOGC=off` measurement now also sets `GOMEMLIMIT` (default `64MiB`;
    override with `PERF_GOMEMLIMIT` or the `gomemlimit` dispatch input, `off`
    unsets it): `scripts/perf/ab.sh` (so `task bench:ab` and `task bench:gate`),
    `scripts/perf/profile.sh` and the competitor harness's `cmd/publish`
    (`-gomemlimit`, recorded as `configs[].gomemlimit` in the results JSON).
    `task bench:matrix` always uses a fixed `GOMEMLIMIT=64MiB`. An invalid value is refused
    up front instead of making every benchmark binary panic.
    Without a limit a GC-off heap only grows, so allocations land on fresh pages
    whose first-touch faults were timed and profiled; the first benchmark of
    each test binary absorbed most of them. GOGC=off timings are therefore not
    comparable with runs made before this change; base and head of one run
    always use the same setting. The limit lets the collector run, so timings
    and instructions/op (`perfdriver`, cachegrind) are no longer pure mutator
    work but include a small GC share (about 0.25% of Ir/op for `join`), and
    the pool drains it causes make allocs/op vary for large-input and
    low-iteration benchmarks (not in the gated suite, where it stays exact).
  - `scripts/perf/baseline` deliberately keeps `GOGC=off` with no
    `GOMEMLIMIT` (and drops an inherited one): it gates absolute allocs/op and
    B/op only, which are exact only when no collection drains the pools.
    `docs/PERFORMANCE_METHODOLOGY.md` documents the whole method.
  - `perf-gate.yml` (new in this release) and `bench-compare.yml` build with
    one pinned Go release, `PERF_GO_VERSION` 1.26.9 (the toolchain of the
    recorded baselines), not the `go 1.26.1` line of the root `go.mod`.
  - `perf-gate.yml` profile mode adds cachegrind cache simulation (32 KiB
    8-way L1i, the Zen 3/4/5 geometry) of the gap queries: instructions, L1i
    and L1d misses per operation and the functions with the most L1i misses.
  - New `matrix` dispatch mode in `perf-gate.yml`: the interleaved A/B over the
    full benchmark matrix (`scripts/perf/matrix-suite.sh`), report only: the
    job is named "Matrix A/B (report only)" and the report heading is
    "Matrix A/B: VERDICT (report only, not a gate verdict)" (`ab.sh -T`,
    `gate -report-only -title`).
  - Every perf artifact and report names the runner CPU model, and the reports
    compare by in-job ratio only: the gate report says so, and the competitor
    harness summary leads with GoSQLX/peer time ratios (`cmd/publish -ratios`)
    instead of absolute ns/op.
  - The LSP benchmark server (`setupTestServer`) discards its output, so
    benchmarks that publish diagnostics no longer time a growing buffer.

- **Token classification moved to `internal/tokclass`** (W3-03a1; internal
  refactor, no behaviour change): the compound-keyword split tables, the
  identifier/keyword → specific-type remaps, the COUNT..MAX → identifier rule
  and the backtick-width rule applied by the parser's preprocess pass now live
  in one internal package that the tokenizer's planned parser-ready mode
  (W3-03b) will share. Tokens, spans, ASTs, errors and every behaviour golden
  are unchanged. A differential test checks the new pass, field for field,
  against a frozen copy of the old one over the benchmark corpus, the SQL
  fixtures and a generated compound-keyword, Unicode-fold, odd-identifier and
  tokenizer-error matrix in all 11 dialects.
- Use per-PR changelog fragments in `changelog.d/` to avoid merge conflicts; collect them into `CHANGELOG.md` when preparing a release.
- Claude Code plugin (`plugins/gosqlx`): prepared for Anthropic's plugin
  directory. Added a listing icon and `privacyPolicyUrl`, and the MCP server
  URL is now the literal `https://mcp.gosqlx.dev/mcp` as the directory
  requires.  The README now states everything the plugin runs and sends.
- VS Code extension: add a CI workflow that compiles, lints and runs the unit tests, and fix the lint errors and stale unit tests it surfaced.

### Performance
- Figures in the entries below were measured when each change landed, against the commit before it, and later changes moved several of them further. The release summary at the top of this section compares v1.17.0 with v1.18.0 directly.
- **Semantic tokens**: pooled highlighting scratch and shared case folding cut 30 KB semantic-token allocs/op by 98.9–99.0% (2,039 to 20, 1,863 to 21, 1,953 to 21 when W6-11 landed; 13/14/14 in this release), B/op by 26.0–26.8% and sec/op by 13.3–14.3% (amd64 layout-randomized gate); the new highlight golden pins output. No behaviour change. [W6-11]
- **Linter**: the lint pipeline uses the pooled parser and pooled dialect tokenizer; behavior is unchanged. [W6-06ab]
- **Linter**: aliasing consistency and four visitor-based rules now reuse the cached preorder AST node list. Violations are unchanged; there is no API or behavior change. [W6-05b]
- **Linter**: rule L007 (keyword case consistency) scans words without allocating (substring words, ASCII upper-casing into a stack buffer before the keyword lookup). Output is unchanged. On the canonical benchmarks (Apple M4, local), `BenchmarkLintRule/L007` allocates about 98% fewer objects (72565 to 1194 allocs/op) and about 97% fewer bytes, and `BenchmarkLintRW` allocates about 12.5% fewer objects. [W6-03]
- **gosqlx**: errors returned by `Parse`, `Validate`, `Lint` and the tree helpers now wrap the sentinel and the underlying error in an unexported `wrapErr` that builds its message lazily, instead of `fmt.Errorf("%w: %w", ...)` on every failure. Error text, `errors.Is` and `errors.As` behaviour are unchanged; only the unexported concrete error type differs. The saving applies to callers that only check `errors.Is`/`errors.As` or drop the message: when the message is built (`err.Error()`, as the LSP and CLI do) the gain is about 2 allocs/op and 3-4% B/op per error (syntax_mid 21 -> 19 allocs). Because the message is now built on demand, `Error()` reflects any later mutation of the inner `*errors.Error` reached through `errors.As`; previously the text was fixed at creation. [W1-03]
- **Linter L010**: scans bytes in a single pass instead of rebuilding
  substrings and running a regular expression; `BenchmarkLintRule/L010` is 67.5% faster on the
  amd64 CI gate and allocates nothing (was 20,758 allocs/op); LintRW
  allocs/op drop 2.3-3.2% across all dialects.
- **Parser joins slice sized from a JOIN lookahead [W4-03]**: when the first JOIN of a FROM clause is appended, `parseJoinClauses` counts the JOIN tokens that follow at the same paren depth (within 256 tokens, stopping at `;`, UNION/EXCEPT/INTERSECT or the closing `)`) and allocates the slice with capacity 1 + that count (max 8) instead of a fixed 2. Join-free statements pay nothing. `ParseE2E/join` and `complex` B/op drop about 20%; no API or AST change. A full slice handed in by a parenthesized join group or a comma table is grown by the same hint. Known edge cost: shapes the lookahead cannot see (`(a JOIN b) JOIN c`, `a JOIN b, c`) incur one extra allocation per statement; the gated suite is unaffected.
- **`ast.ReleaseAST` is O(1) for parser-built trees that hold no pooled nodes**: the parser counts the nodes it draws from the AST pools and tells
  `ReleaseAST` through an internal hook (`pkg/sql/internal/astrelease`). When
  the count is zero, which covers ordinary SELECT/INSERT/UPDATE/DELETE
  without tuples or arrays, the release walk is skipped. Trees with pooled
  draws and all hand-built trees keep the full walk. No exported API or
  output changes. [W4-01]
- **Linter**: `linter.Context` gains an additive `Nodes()` method returning every AST node in `ast.Inspect` preorder, built once per `Context` and cached (reset by `WithAST`). The 13 AST rules that each walked the tree with `ast.Inspect` now iterate that shared list; violations are unchanged (none of those walks pruned a subtree); `Nodes()` is safe for concurrent callers (lock-free atomic per-`Context` snapshot, no process-wide lock), so rules may still `Check` one shared `Context` in parallel. [W6-05a]
- **Security**: `Scanner.ScanSQL` now skips the dollar-quote stripping lexer, the identifier-tautology regex and the ClickHouse table-function regex on inputs that provably cannot match them, using linear-time necessary-condition guards (`hasDollarOpener`, `hasEqualIdentPair`, `hasTableFnCandidate`). The regexes still confirm every finding, so results are byte-identical (guarded by a guards-on/off equivalence test over the real-world corpus and 200k random inputs); no API or behaviour change. [W6-01]
- **Security**: `Scanner.ScanSQL` checks every pattern's required literals with a single Aho-Corasick pass over the input, folding case inline instead of searching once per literal per pattern. Alternation-, optional- and assertion-aware filters include the ClickHouse table-function names, stacked-query verbs and UNION system schemas, so fewer regexes run. The case-folded input copy and its pool are removed. Findings remain byte-identical, guarded by presence-exactness differential tests, generated-match soundness tests and the existing prefilter on/off and guards equivalence sweeps. No API or behaviour change. [W6-08]
- **Tokenizer**: `time.Now`/`time.Since` are now read only when metrics are enabled (previously twice per tokenization even when disabled). If metrics are toggled on mid-call the call is not recorded. No API or token-output change [W1-02].
- **Tokenizer**: keyword and compound-keyword-start lookup now uses a single fused-hash open-addressed table (one FNV-1a hash computed while upper-casing, one probe) instead of two Go map lookups per identifier. The table is filled in a fixed order (hot keywords first, then sorted) so its probe layout is deterministic across processes. No behaviour change; token output is identical [W2-01].
- **Tokenizer**: token Start/End locations are now computed from a cached current-line window (a range check and a subtraction) instead of two calls to the non-inlinable position lookup per token; out-of-window offsets take the existing lookup. Token positions are identical, including after a UTF-8 BOM and across pooled-tokenizer reuse (guarded by an oracle test). [W2-02]
- **Tokenizer**: `@param` and SQL Server `@@var` token values are now slices of the input instead of `"@"+name` concatenations, removing one string allocation per parameter (SQL Server real-world allocs/op -90% to -100%, MariaDB/MySQL/Snowflake -50% to -67% on the large cells). Names that `readIdentifier` treats specially (`U&` escapes, a single letter before a quote, compound-keyword starts such as `@group by`, non-ASCII names) keep the previous path, so token types, values and spans are identical (pinned by a golden over 9 dialects). [W2-03]
- **Tokenizer**: tokens are now built in place. The scanner and its token readers write each token's fields directly into its slot of the output slice instead of returning a 40-byte `models.Token` by value that was then copied into a 72-byte `models.TokenWithSpan` and appended. On amd64 those copies reloaded just-spilled structs with 16-byte loads that cannot be store-forwarded. Token output, spans and errors are identical (token goldens unchanged); no API or behaviour change. [W2-10]
- **Pools**: the tokenizer, parser and AST pools now count Get/Put through precreated, cache-line padded atomic counters (`internal/poolstats`) instead of an RWMutex-guarded map keyed by pool name, removing a lock, map lookup and string hash from every pool operation. Named custom pools keep the map path; counting is gated on `metrics.Enable()` since W1-07 (see Breaking Changes). [W1-01]
- **Parser**: token preprocessing now takes a type-gated fast path. Only identifier, keyword, aggregate and compound tokens take the normalisation path; every other token is appended with a single copy. Output is identical (guarded by an old-versus-new differential test); no API or behaviour change.
- **Parser**: the parser's current token is now a pointer into its token slice (with a per-parser zero EOF sentinel) instead of a 72-byte copy made on every `advance`, and `peekToken` returns a pointer, which removes most GC write-barrier work and struct copying from the parse loop. Parse results, errors and positions are byte-identical (behaviour goldens plus a recovery-path differential); no API change. A zero-value `&Parser{}` keeps working. [W3-02]
- **Fingerprint, formatter, transform**: `fingerprint.Normalize`/`Fingerprint`, `Formatter.Format` and `transform.ParseSQL`/`ParseSQLWithDialect` tokenize through the internal pooled token scratch instead of the public `TokenizeString`. `Normalize` allocates 42-70% fewer bytes/op and `transform.ParseSQL` 49-78% fewer, with 2-3 fewer allocs/op and no output change. [W5-01]
- **Formatter**: compact formatting (`ast.CompactStyle()`, no clause newlines, no semicolon, no line width, no target dialect, preserve or upper keyword case) now renders SELECT, INSERT, UPDATE and DELETE through each statement's `SQL()` instead of the visitor renderer, and a single compact statement skips the parts slice and join. `Render/compact/*` is 27-49% faster with 1 alloc/op (was 4-42) and 60-82% fewer bytes/op; `Normalize` and `Fingerprint` are 6-13% faster with 15-39% fewer allocs. Output is byte-identical (differential test over every corpus statement in 9 dialects and all option combinations); lowercase keywords, target-dialect rewrites, set operations and ALTER TABLE keep the visitor path. [W5-02]
- **Parse stack reservation**: every tokenize-then-parse path reserves goroutine stack once, before tokenizing, through the internal `internal/stackgrow` package (no public API). It covers the gosqlx, parser, formatter, fingerprint, transform, linter and LSP pipelines, plus a backstop in the parser core for low-level callers. A parse on a fresh goroutine now copies its stack once, while its frames are shallow, instead of 2-3 times during the parse; `BenchmarkParseFresh` on the amd64 layout-randomized perf gate: simple_select -58%, join -44% (borderline: -39.7% to -43.9% across six runs, -43.86% in the latest, meets the -40% target in five of six), complex -25% (target missed, -22.7% to -26.1% across six runs, -24.60% in the latest), insert -57%, update -59%, delete -66%; suite geomean -7.95% in the latest run. Results, allocs/op and B/op are unchanged. Memory: a goroutine that parses keeps a stack of at least 16 KiB until it exits or a GC shrinks it (before: 4-16 KiB depending on the statement; Windows lands at 32 KiB); long-lived worker goroutines see no change after their first parse. [W1-04]
- **Pools [W1-07]**: Skip the atomic pool Get/Put counter updates while metrics are disabled, so the default (metrics off) path pays one predictable branch instead of one locked add per pool Get and per Put (six per Parse). Allocations and bytes per operation are unchanged. Microbenchmark results for `PoolGetPut/serial` are CPU-dependent: Intel Xeon 6975P-C -38.7% to -39.9%, AMD Zen5 (EPYC 9V45) -31.5% to -34.9%, AMD Zen4 (EPYC 9V74) about -5%, and AMD Zen3 (EPYC 7763) +2.9% to +5.4% (a microbenchmark loss). No significant end-to-end change (Zen3 ParseE2E/ParseRW and suite geomean +0.30%, p=0.114; allocs/op and B/op unchanged); see the pull request for the amd64 gate numbers.
- **Keywords**: case-insensitive lookups avoid allocations for pure-ASCII words up to 64 bytes. No behaviour change. [W2-07]
- **Parser**: function arguments, the SELECT list, GROUP BY and ORDER BY are now collected on parser-owned scratch stacks and copied once into exact-size slices (previously grown with `append` from a fixed capacity). A `FunctionCall` with up to three arguments shares one allocation with its argument array, and a `SelectStatement` shares one with its single `From` entry and, for up to four columns, its `Columns` array. Parse allocations drop 28% on `aggregate` (18 to 13) and 12% on `complex` (50 to 44), and allocs/op fall on every SELECT-shaped parse row (INSERT, UPDATE, DELETE, tokenizer-error paths and the pool and tokenizer-only benchmarks are unchanged, as they never reach the list builders). In the layout-randomized amd64 CI perf gate (20 layouts per arm, AMD EPYC 7763) the suite geomean moved -0.79% (p=0.004), the parse aggregate -3.24% (p=0.005, not significant after Benjamini-Hochberg correction, low power) and `complex` -1.35% (not significant); instructions/op fell 3.48% on the aggregate and 1.13% on `complex`, and allocs/op on the end-to-end parse fell from 18 to 13 (aggregate) and from 49 to 43 (complex). No gated benchmark regressed in time. Slice capacity and lifetime changes are listed under Behavior changes. No exported API change. [W4-04]
- **Identifier quoting**: checks names byte by byte with a class table, falling back to the rune loop for non-ASCII names; reserved-name lookup uses a first-letter/length index derived from the word list instead of a map lookup. `AST.SQL()` and formatter output are byte-identical. `BenchmarkRender` is about 10% to 17% faster on `sql` and 4% to 10% on `readable` on the amd64 CI runner, with unchanged allocs/op and B/op (see the PR for the measurement method and its limits).
- **Token-stream Normalize and Fingerprint [W5-08]**: defaults tokenize once,
  normalize into a pooled byte buffer and hash its bytes directly for
  fingerprints. The authoritative final-head layout-randomized amd64 CI run
  (perf-gate run 43274969051, head 528b38c9, AMD EPYC 9V74, 20 layouts per
  arm, A/A' 0/52, base 1f828000) reports `Normalize` changes of -67.80%
  (simple_select, 0.32x of baseline), -53.85% (join, 0.46x) and -53.87%
  (complex, 0.46x); allocs/op fall from 5/21/62 (at that base, after W5-01/W5-02; 12/42/113 in v1.17.0) to 1 and B/op by 95.92%,
  94.22% and 93.73%; the suite geomean is -5.05% (p<0.001) with no gated
  regression. No target met the PLAN threshold (<= 0.30x) on the final head.
  Earlier runs on other runners (AMD EPYC 7763: 0.35x/0.46x/0.44x; AMD EPYC
  9V45: 0.26x/0.39x/0.375x) are not comparable across CPUs; `simple_select`
  met the PLAN threshold only on the 9V45 run, and `join` and `complex` missed
  it on every run. A CPU profile of
  `Normalize/complex` on arm64 splits the time roughly 37% tokenize,
  37% `appendNormalV2` and under 5% hashing and
  pooling, so the remaining cost is the shared tokenizer plus the normal-form
  writer, not allocation. The legacy mode (`ModeLegacy`) is unchanged within
  noise (geomean -1.4% vs origin/main, local arm64, indicative).
- **Security**: `Scanner.Scan` walks the AST with a pooled struct visitor instead of a per-call closure and ancestor slice. On the amd64 layout-randomized perf gate (20 layouts per arm), `BenchmarkScanASTRW` B/op is -53.27% to -58.31% on all eight dialects (target -45% met), allocs/op about -29% to -33%, and time -12.3% to -17.9% (all p<0.001, none worse). Findings are byte-identical (differential test against the previous implementation over the corpus); no API or behaviour change. [W6-02]
- `LintString` and wrappers tokenize into pooled scratch storage and release the
  parsed AST after the rules run: `LintRW` B/op -40% to -45% and allocs/op -6% to
  -7% across all eight dialects, `LintParallel/lint` B/op -41%.
- **Security**: Replace the stacked-query regex scans with a single matcher per SQL view, preserving finding order and match text, behind the same keyword prefilter as before. On amd64 (layout-randomized CI gate) `ScanSQLStackedScript` is 70-78% faster (1 MiB: -78%) and `ScanSQLParams`/`ScanSQLRW` are 2-4% faster; `ScanSQLLarge` is unchanged within noise. No API or behavior change. [W6-09]
- **Transpiler**: `Transpile` skips operator retargeting when the source cannot contain a retargetable construct; it runs `ast.RetargetOperators` only when the source contains `^ | & # ~ @ ? ! { $`, `<<`, `>>` or `->` (plus the conservative pairs `<-`, `=>`, `:=`; `U&` is caught by `&`). These are detected in the same single byte pass as the existing prefilters. Plain comparisons, arithmetic, joins and DML skip the reflective walk. Output and error text are unchanged, enforced by `TestPrefilterEquivalence`, `TestTranspileDifferential` and new per-construct and skip-invariant tests. No API change. amd64 CI matrix A/B (20 randomized layouts per arm, 17 complete): `BenchmarkTranspileRW` cross pairs about -14% to -19%, small cross-dialect shapes about -31% to -37%. [W7-01]
- **Dialect detection [W7-09]**: `DetectDialect` uses a lazily built, compact single-pass matcher with no per-call allocations (1 to 0 allocs/op, 48-80 B/op to 0; 72 KiB to 0 on a 64 KiB input). On the amd64 perf gate (run 43207955894, AMD EPYC 9V45, 20 layouts per arm) every non-empty case is significantly faster (p<0.001), about 3.1x to 5.5x: PostgreSQL 5.5x, MariaDB 4.7x, Snowflake 4.7x, MySQL 4.65x, generic 4.6x, SQL Server 4.8x, Oracle 4.4x, mixed 4.1x, 64 KiB 3.1x. The 2 ns `empty` case moves by layout noise between gate runs (-24.9% here, +0.7% in another) and is not claimed (0 allocs before and after). The 4x PLAN target is met for every case except the 64 KiB input (3.1x), which misses it; earlier runs on other runner CPUs also missed it for generic, MySQL, Oracle and mixed. All rows are reported in the PR body from the CI gate.
- **C binding [W8-01]**: pooled JSON and result scratch, AST release, typed extraction results, and a bounded linter cache reduce parse allocations by 6/op (about 620–670 B/op), lint by 14/op (about 1.2–1.6 KB/op), metadata extraction by 3/op (about 620–1,420 B/op), and table extraction by 8/op (about 630–690 B/op) in the small/medium/large benchmarks. The C ABI and JSON bytes are unchanged.
- **Playground**: parse returns compact typed AST JSON v1 on request. amd64 layout-randomized perf gate (20 layouts, p<0.001): parse -76.4/-74.8/-85.6% sec/op and lint -34.5/-26.8/-29.3% sec/op for small/medium/large inputs, with allocs/op and B/op down. Payload bytes -75.7/-73.2/-91.6% (local, deterministic). Playground lint removes a second parse. [W8-04]

### Behavior changes
- **Validate blank input**: `parser.Validate` and `parser.ValidateBytes` have
  always returned E2005 for empty or ASCII-whitespace-only input. Comment-only
  input (`-- c`, `/* x */`, `;`, `-- c\n;`) has always returned E2005 through
  all parser entry points and `gosqlx.Validate`/`Parse`. The parser behavior
  change is limited to `parser.ValidateWithDialect` and
  `parser.ValidateBytesWithDialect`, which now return E2005 for blank input
  instead of nil. `gosqlx.Validate` now wraps E2005 or E2004 in `ErrSyntax` for
  empty or whitespace-only input, replacing the unstructured “empty input”
  error; `errors.As` now finds the structured error. C binding
  `gosqlx_validate_dialect` has the same error change.
  **Migration:** only `parser.ValidateWithDialect`,
  `parser.ValidateBytesWithDialect` previously accepted blank input;
  comment-only input was never accepted.
  `gosqlx.Validate` and C/Python callers should match with
  `errors.Is(err, gosqlx.ErrSyntax)` or the error code, rather than the
  “empty input” text.
- **Linter L010 (redundant whitespace)**: violation columns are byte
  positions on lines with invalid UTF-8. They were shifted before because
  invalid bytes were replaced with U+FFFD (3 bytes) while scanning. Valid
  UTF-8 is unaffected.
- LSP documentSymbol outline ranges now use exact parser statement spans; see Fixed. Clients see different (correct) ranges; positions remain byte columns.
- **Goroutine stack after a parse**: a goroutine that has parsed keeps a stack of at least 16 KiB (32 KiB on Windows, 16-32 KiB under `-race`) until it exits or the GC shrinks it; before it was 4-16 KiB depending on the statement. The internal stack reservation each parse entry point makes (`internal/stackgrow.Reserve`), when made deep inside an already-large stack (for example an LSP or JSON-RPC handler) can land the goroutine at 32 KiB, since the frame is added on top of the stack in use. Results are unchanged. [W1-04]
- Compound keyword parts now have precise per-word spans across source-aware parser and model-token entry points and LSP diagnostics. `INSERT INTO t (group by) VALUES (1)` reports `expected ), got BY` at 1:22 instead of 1:16; `UPDATE t SET order by = 1` reports `expected =, got BY` at 1:20 instead of 1:14. Error codes, messages and hints are unchanged for these INSERT/UPDATE examples.
- General rule: any error reported at the second word of a merged compound keyword (BY of GROUP BY/ORDER BY, JOIN of INNER/LEFT/RIGHT/OUTER/FULL/CROSS JOIN, SETS of GROUPING SETS) now points at that word instead of the first, with the message unchanged. For example, in postgresql and generic, `REVOKE ALL ON t FROM order\n by` now reports `expected semicolon or end of statement, got BY` at 2:2 instead of 1:22.
- `parser.ParseBytesWithTokens` returns per-part spans for reconstructable two-word compounds, including multiline separators. Public tokenizer output remains unchanged.
- Utility grammar changes because the second word of a single-line compound is no longer mistaken for a delimited (quoted) identifier: they now behave like the multiline `GROUP\n by` and `order\n by` forms already did. Quoted grantee names retain their quoting. Specifically:
  - `GRANT SELECT ON t TO GROUP by` and `REVOKE ALL ON t FROM GROUP by` are now accepted in generic, postgresql, mysql, mariadb, oracle, snowflake, bigquery, redshift and clickhouse; previously they failed with `expected grantee, got GROUP` at 1:22.
  - In sqlserver, `GRANT SELECT ON t TO GROUP by`, `REVOKE ALL ON t FROM GROUP by` and `REVOKE ALL ON t FROM order by` were accepted and are now rejected with `expected operand after BY, got EOF` at 1:30. BY and GROUP are reserved in T-SQL.
  - In the other non-SQLite dialects listed above, `REVOKE ALL ON t FROM order by` changes its error from `expected grantee, got ORDER` at 1:22 to `expected semicolon or end of statement, got BY` at 1:28.
  - SQLite continues to reject all three statements with `expected statement, got IDENTIFIER` at 1:1.
- **Parser AST slices [W4-04]**: `Columns`, `GroupBy`, `OrderBy` and `FunctionCall.Arguments` now have `len == cap` (they used to carry spare capacity), so a caller that appends to them reallocates instead of writing into spare space; trees are otherwise identical (guarded by the behaviour goldens). Lifetime trade-off: because the blocks are co-allocated, retaining only `Columns`, `From` or `Arguments` of a released tree keeps the whole block (up to 600 B) alive.
- **Dialect detection [W7-09]**: Tied positive scores now resolve in a fixed order: Oracle, Snowflake, PostgreSQL, MySQL, SQL Server, MariaDB, SQLite; previously the result depended on map iteration order. Input with only `NVL` now always returns Oracle (previously about 87% Oracle, otherwise Snowflake), and `TOP` with a backtick now always returns MySQL (previously about 87% SQL Server).
- **Playground (`gosqlxLint`)**: with any explicit dialect, including `generic`, a tokenizer error is now reported as `gosqlx: tokenize error: Error E1002 ...` (what the no-dialect path and gosqlx.Lint already report) instead of `gosqlx: syntax error: Error E2004 ... tokenization error: ...`. `parse_error_span` is unchanged (it already resolved to the innermost positioned error). Library `gosqlx.Lint`/`LintWithDialect` are unchanged. [W8-04]
- **Playground (`gosqlxLint`)**: SQL with no statements (blank, whitespace or comment-only) gets no `parse_error`, matching `gosqlx.Lint` (the linter treats it as "nothing to lint", not a syntax error). No `parse_error` on comment-only input is a maintainer-confirmed behaviour change. Library `gosqlx.Lint`/`LintWithDialect` are unchanged. The AST and Analyze tabs still report the parse error. [W8-04]

### Fixed
- Claims checks now verify that published benchmark results were measured at the latest release tag commit.
- **AST**: `AlterTableStatement.SQL()` now separates multiple ALTER TABLE actions with commas, matching the compact formatter and preserving action boundaries when re-parsed.
- **Playground**: the GoSQLX WebAssembly module now runs in a Web Worker, so
  loading the parser and every parse, format, lint, analyze, highlight and
  transpile call no longer block the page. The playground computes only the
  open tab (plus lint, which marks errors in the editor) and the rest when a
  tab is opened. Total Blocking Time on `/playground/` dropped from ~490 ms to
  ~80 ms in local Lighthouse runs at CI-equivalent CPU throttling, which ends
  the Lighthouse CI performance failures on slower GitHub runners.
- **ClickHouse and Snowflake lambdas keep their body** (#897): `->` in these
  dialects is now parsed as the lambda operator, so `arrayMap(x -> x * 2, a)`
  is `x -> (x * 2)`. It used to parse as the JSON arrow, `(x -> x) * 2`, and
  formatting or transpiling for ClickHouse or Snowflake, including identity
  transpiles, emitted `arrayMap((x -> x) * 2, a)`. The new
  `BinaryExpression.Lambda` field marks these nodes. Transpiling a ClickHouse
  or Snowflake lambda to the generic dialect now parenthesizes its body,
  `arrayMap(x -> (x * 2), a)`, because the generic parser reads `->` as the
  tight-binding JSON arrow; it used to emit `arrayMap(x -> x * 2, a)`, which
  reads back as `(x -> x) * 2`. Transpiling a lambda to
  a dialect without lambdas (PostgreSQL, MySQL, MariaDB, SQLite, SQL Server,
  Oracle) now returns an error: written as that dialect's `->` it would mean
  JSON extraction or regroup as `(x -> x) * 2`. In the other direction, a
  JSON `->` or `->>` transpiled to ClickHouse or Snowflake now returns an
  error, because there `->` is the lambda operator (and `->>` Snowflake's
  flow operator) and the output would be read back as a lambda. Parsing
  `->>` with the ClickHouse or Snowflake dialect is now an E4001
  unsupported-feature error (`the ->> operator is not supported in ...`);
  it used to parse as a JSON node, which formatted unchanged.
- **`U&'...'` in Oracle, Snowflake and ClickHouse is an error** (#898): these
  dialects have neither Unicode-escape literals nor an `&` operator. The
  literal was read as `U & '...'`, and formatting or transpiling then emitted
  `BITAND(U, '...')` or `bitAnd(U, '...')`. Tokenizing `U&'...'` or `U&"..."`
  in these dialects now returns an E4001 unsupported-feature error. A spaced
  `U & '...'` and all other dialects are unchanged: in MySQL, MariaDB, SQL
  Server and SQLite `U&'x'` is still `U & 'x'`, and PostgreSQL still reads it
  as a Unicode-escape literal.
- **Parser**: `CREATE OR REPLACE FUNCTION` with an `AS $$ ... $$` body now parses when no dialect is set. The generic end-of-statement scan, which the default parser and the MySQL, MariaDB and SQLite dialects use, treated the `REPLACE` of the header as a MySQL-family `REPLACE` statement and ended the `CREATE` there; a word following `OR` is now always part of the current statement (`OR REPLACE` / `OR ALTER` headers, and nothing valid ends an expression with a bare `OR`). As a result, `CREATE OR REPLACE <object>` headers are no longer split at `REPLACE` in those dialects either (for example `CREATE OR REPLACE FUNCTION ... AS $$ ... $$` under `mariadb`, which earlier failed with E2002 at `REPLACE`; MySQL and SQLite now also accept `CREATE OR REPLACE` headers for objects they do not define, such as Snowflake streams); `REPLACE INTO` still parses as a statement in the MySQL dialect.
- **LSP documentSymbol ranges** now come from the parser's statement spans. Statements without positioned children (DROP, TRUNCATE, CREATE TABLE, ALTER TABLE, CREATE INDEX) no longer report the range from 0:0 to the first `;`, and MERGE ranges no longer start partway through the statement at its first positioned child. A statement no longer extends over the statements that follow it on the same line. Range construction no longer rescans the document per statement (O(N²) → O(N) for GO-separated or long-prefix scripts). Behaviour change for LSP clients: outline ranges differ, and are now exact. Positions are still byte columns.
- `gosqlxValidate` now honours its dialect argument. [W8-04]

### Security
- Update website and VS Code extension npm dependencies to fix Dependabot alerts: Next.js 16.4.6 (use-cache disclosure), `@azure/msal-node` 7.2 via `@azure/identity` 4.14, `glob` 14 and `minimatch` 11.

## [1.17.0] - 2026-10-31 — Real-World Dialect Corpus, Dialect-Faithful Round Trips, Security Scanner & LSP Hardening

Covers everything merged since v1.16.0, mostly the October 2026 dialect audit:
a 2,813-statement real-world corpus across eight dialects that now parses,
formats, re-parses identically and keeps every word, guarded by a ratchet test;
new syntax across Snowflake, BigQuery, ClickHouse, SQL Server, MySQL/MariaDB
and PostgreSQL; per-dialect lexing and rendering (numeric and Unicode-escape
literals, `#` comments, quoted identifiers, SQL Server `GO` and Oracle `/`
lines); safer transpilation; a hardened `ScanSQL` and an AST scanner that
walks the whole tree; and an LSP server that advertises the spec's
`textDocumentSync` key and survives malformed input.
The release is source-compatible: exported signatures are unchanged apart from
additions. Runtime behaviour does change (parse acceptance per dialect, SQL
Server `GO` and `top`, statement termination, numeric lexing, fingerprints,
statement counts, LSP capabilities), so read **Behavior changes** before
upgrading.

### Behavior changes
- **SQL Server `GO` inside a statement is an error**: a line holding only
  `GO [n]` inside a statement is now a parse error ("GO batch separator inside
  a statement"), matching sqlcmd, instead of a column or alias named `go`.
  `GO 0` / `GO 1.5` alone on a line report "invalid GO repeat count". (#868)
- **`AST.Statements` holds batch separators**: SQL Server `GO` is kept as an
  `*ast.BatchSeparator` node (with its optional `RepeatCount`; repeated batches
  are not expanded) instead of being discarded. Code that iterates
  `AST.Statements` or recovery results must skip these nodes. Statement counts
  (`gosqlx analyze`, `gosqlx parse`, the MCP `parse_sql` tool and the C
  binding's `statement_count` / statement types) exclude them. (#867)
- **SQL Server `top` is reserved**: unquoted `top` (any case) is a syntax
  error where a table name, INSERT/UPDATE/DELETE/MERGE target, table alias or
  select-item alias is expected (`SELECT * FROM top`, `INSERT INTO top ...`);
  quote it as `[top]`. (#880)
- **Statements end at their grammar**: outside SQL Server, a utility statement
  (`SET`, `USE`, `GRANT`, `COPY`, `CALL`, ...) followed on the next line by
  another statement without `;` is an error; only a transaction statement on
  its own line is accepted without a separator. Statements whose definition
  holds a statement (`PREPARE ... AS`, `DECLARE ... CURSOR FOR`, `CREATE
  FUNCTION`/`PROCEDURE`/`TRIGGER`/`EVENT`/`RULE`/`TASK`/`VIEW` with a
  single-statement, `RETURN` or `BEGIN ... END` body, `LOAD DATA`) end with
  that definition, and `GRANT`, `REVOKE`, PostgreSQL `COPY`, `CALL`, `VACUUM`,
  `ANALYZE`, `LISTEN`, `UNLISTEN` and `NOTIFY` end with their grammar, so
  trailing tokens or a following statement without `;` are an error on the
  same line as well (`VACUUM t junk`, `LISTEN c extra`). MySQL / MariaDB /
  Oracle `ANALYZE TABLE` keeps its as-written handling. (#867, #872, #878)
- **Utility statements are gated per dialect**: they are accepted only in the
  dialects that have them (`VACUUM` in PostgreSQL/SQLite,
  `LISTEN`/`NOTIFY`/`CLUSTER`/`DISCARD` in PostgreSQL,
  `FLUSH`/`OPTIMIZE`/`LOCK TABLES`/`KILL` in the MySQL family, `PRAGMA` in
  SQLite, `DO $$ ... $$` in PostgreSQL, `LOAD DATA` in the MySQL family and
  BigQuery, `SHOW` not in SQLite/SQL Server/Oracle, no `SET`/`GRANT` in
  SQLite, ...); a parser without a dialect still accepts all of them. (#872)
- **Per-dialect grammar checks**: transaction statements are checked against
  each dialect's grammar (`BEGIN banana` is rejected); `<=>` is accepted only
  in MySQL, MariaDB and PostgreSQL (pgvector) and `==` only in SQLite and
  ClickHouse; an unbalanced SQL Server `BEGIN ... END` block, or an
  `IF`/`WHILE` without a body, is an error. MySQL / MariaDB `:=` inside an
  expression assigns only to a user variable (`SELECT @v := 1`); `f(a := 1)`
  and `arr[1:=2]` are errors. PostgreSQL `f(a := 1)` parses as a named
  argument, written back as `f(a => 1)`. (#867, #872)
- **Numeric literals are lexed per dialect**: numeric words without
  whitespace no longer silently become a number plus a column alias, and
  numeric spelling is retained. Differences from the previous lexer (#874):

  | Dialect | Numeric changes | Unicode-escape changes |
  | --- | --- | --- |
  | PostgreSQL | `1_000`, `1_000.000_1`, `0o17`, `0b101`, and base-prefix separators such as `0x_FF` are single numbers. Malformed forms (`1x`, `0x`, `1__0`, `1_`, `1FROM`) error. | `U&'...'` with optional `UESCAPE` (comments allowed before it) is validated and preserved as one literal; `U&"..."` decodes to a quoted identifier usable wherever a name is. Malformed escapes error. |
  | MySQL / MariaDB | `0b101` is a single bit literal; `1x`, `1_000`, and bare `0x` are identifiers rather than number/alias pairs. A number with a fraction still ends before a name (`1.5a` is `1.5 AS a`). | Unchanged: `U&'x'` remains separate `U`, `&`, and string tokens. |
  | SQLite | `1_000` is one number; numeric trailing junk and unsupported `0b101` error. | Unchanged. |
  | ClickHouse | `1_000` and `0b101` are single numbers; numeric trailing junk errors. | Unchanged. |
  | SQL Server | Numeric trailing junk, including `1_000` and `0b101`, errors; a keyword written against a number (`1AS x`) is still accepted. | Unchanged. |
  | Oracle | `1d`, `1.5f`, `1e5D` (BINARY_DOUBLE/BINARY_FLOAT) are single numbers. Storage sizes (`100M`, `8K`, `2G`) keep their units wherever a size appears; keywords against a number (`1FROM`) are accepted; other trailing junk, `1_000` and `0b101` error. | Unchanged. |
  | Snowflake / BigQuery / Redshift | Numeric trailing junk, `0b101` and `1_000` error. | Unchanged. |
  | generic | As Oracle for storage sizes and keywords; `1d`, `1x`, `1_000`, `0b101` error. | Unchanged. |

  `0x1F` remains a single hex literal in every dialect.
- **MySQL / MariaDB `#` line comments**: with the MySQL or MariaDB dialect, `#`
  starts a line comment, like `--`. The tokenizer records it in `Comments`
  (re-emitted by the formatter), `SplitStatements` no longer splits on a `;`
  inside it, and transpiling to another dialect drops it instead of emitting
  `#` (PostgreSQL XOR). Previously `WHERE x = 1 # c` parsed `#` as an operator
  and `SELECT a FROM t # c` failed with E2002. Other dialects keep their `#`
  meaning (PostgreSQL `#`, `#>`, `#>>`, `#-`; SQL Server `#temp`; Oracle
  `emp#`). (#881)
- **Unrepresentable string bytes are errors**: a raw NUL or Ctrl-Z byte inside
  a string literal is an error in dialects whose literals cannot spell it back
  (NUL without backslash escapes; both without a dialect; Ctrl-Z in
  ClickHouse; both in Snowflake). Formatting used to drop or rewrite it,
  changing the value. (#867)
- **Fingerprints keep identifier quoting**: `fingerprint.Normalize` and
  `Fingerprint` keep identifier quoting (`SELECT "A" FROM "T"` used to
  normalize to `SELECT A FROM T`), so fingerprints of queries with quoted
  identifiers differ from earlier releases. Re-compute stored fingerprints
  after upgrading. (#867)
- **`gosqlx.Lint` / `LintWithDialect` report invalid SQL**: SQL that does not
  tokenize or parse returns an error wrapping `ErrTokenize` or `ErrSyntax`
  together with the violations of the text and token rules. Callers that
  ignored the error and treated an empty result as clean must now check it.
  `linter.FileResult` gains `TokenizeError`, `ParseError` and `SyntaxError()`;
  `gosqlx lint` exits 1 on syntax errors. (#867)
- **Formatting refuses to drop comments**: `gosqlx.Format` and `gosqlx format`
  keep comments and optimizer hints (see Fixed); input whose hints or MySQL
  `/*! ... */` comments cannot be placed faithfully is refused with
  `formatter.ErrUnplaceableComment` instead of being rewritten without them.
  (#867)
- **Transpilation refuses lossy output**: string literals and quoted
  identifiers are rendered with the target dialect's escape rules and
  delimiters, and unrepresentable literals return an error rather than
  changing their value. SQL Server `GO` scripts targeting another dialect,
  operators the target cannot express, `LIMIT` on a set operation without
  `ORDER BY` for SQL Server, `TOP ... PERCENT` / `WITH TIES` where the target
  has no equivalent, and rewrites nested deeper than 512 levels return an
  error instead of emitting changed or invalid SQL. (#867, #874, #876, #883,
  #887)
- **PIVOT / UNPIVOT `IN` lists** require commas between entries and an alias
  after `AS` in every PIVOT dialect. Where bare aliases are supported,
  `IN (a b)` is one entry (`a AS b`); otherwise a missing comma is rejected.
  `IN ('a' AS)` no longer silently drops the `AS`. Numeric UNPIVOT row aliases
  after `AS` are limited to BigQuery and Oracle. (#857)
- **LSP capabilities key**: `initialize` advertises `textDocumentSync`, as the
  LSP specification requires, instead of the non-standard
  `textDocumentSyncOptions`; unknown methods are answered with `-32601`
  (MethodNotFound) instead of `-32603`. Clients that read the old key must
  switch. (#882, #887)

### Security
- **`ScanSQL` bypasses closed**: the string scanner (also used by MCP, the C
  binding and WASM) matches comments between keywords (`UNION/**/SELECT`,
  `SLEEP/**/(5)`, `;--\nDROP`, `#` comments, `/*/`, MySQL `1--1`) through
  comment-free views of the text under each quoting and escaping convention,
  and scans MySQL/MariaDB `/*! */` and `/*M! */` bodies. Dollar-quote stripping
  no longer runs inside quoted strings or identifiers. Tautology and comment
  checks cover the whole input instead of the first 10,000 bytes, and inputs
  above 10 MiB get a CRITICAL `INPUT_TOO_LARGE` finding whatever the severity
  filter. (#885)
- **`Scanner.Scan(tree)` walks the whole AST**: time-based, out-of-band and
  tautology patterns are detected inside CTEs, derived tables and subqueries,
  CASE/CAST/IN/BETWEEN/ANY, ORDER BY/GROUP BY, JOIN ON, window specs, FILTER,
  LIMIT, LATERAL/APPLY, PREWHERE, QUALIFY, CONNECT BY, RETURNING, ON CONFLICT,
  INSERT ... SELECT, MERGE, CREATE TABLE AS, CREATE [MATERIALIZED] VIEW and
  EXPLAIN, matching `ScanSQL`. UNION injection checks also run on set
  operations nested in CTEs and subqueries, and the UNION NULL-padding check
  matches the parser's NULL literal. Qualified column comparisons such as
  `a.id = b.id` are no longer reported as tautologies. (#879, #885)
- **Raw-text statements are scanned**: raw dialect statements and standalone
  `VALUES` are scanned for injection patterns. (#871)
- **CLI security scan merges both scanners**: `gosqlx analyze --security` and
  `gosqlx lint`'s security pass run `ScanSQL` as well as the AST scan and merge
  the findings, so `SELECT 1; DROP TABLE users` is reported as CRITICAL instead
  of clean. (#887)
- **C binding**: every C export recovers from panics and returns an error
  instead of crashing the host process. (#871)

### Added
- **Real-world dialect corpus**: `testdata/realworld/<dialect>/` holds 2,813
  production-style statements across PostgreSQL, MySQL, MariaDB, SQL Server,
  Oracle, SQLite, Snowflake and ClickHouse. `TestRealWorldCorpus` runs each
  through split, parse, format, reparse, idempotency and dropped-word checks
  against a ratchet list (`testdata/realworld/known_failures.txt`, regenerate
  with `-update-known-failures`): a new failure fails the test, and so does a
  listed failure that now passes. Every statement now passes and the list is
  empty (1,327 failures before). `scripts/dialect-audit` runs the same checks
  on any SQL file; `BenchmarkRealWorldParse` and `BenchmarkRealWorldParseFormat`
  measure the corpus. (#866, #867)
- **New syntax**: Snowflake PIVOT `DEFAULT ON NULL`, ClickHouse FINAL/SAMPLE
  (also on joined tables, `TableModifiers.Sample`; decimal sizes and offsets
  only, held in inspectable expression fields), SQL Server `INSERT TOP`, MySQL
  / MariaDB `ALTER TABLE` partition actions (ADD/DROP [IF [NOT] EXISTS],
  TRUNCATE, REORGANIZE, COALESCE, EXCHANGE, ANALYZE/CHECK/OPTIMIZE/REBUILD/
  REPAIR, DISCARD/IMPORT, REMOVE/UPGRADE PARTITIONING, ALL), PostgreSQL
  `ROWS FROM` and array subscripts, ROLLUP/CUBE/nested GROUPING SETS inside
  GROUPING SETS, and identity constraints (a column with more than one of
  DEFAULT, an identity clause and a generation expression is rejected).
  Partition actions outside the structured grammar still parse as as-written
  `AlterTableOther` text. (#873)
- **BigQuery PIVOT / UNPIVOT**: the parser gated PIVOT/UNPIVOT on a hard-coded
  SQL Server / Oracle / Snowflake list, so BigQuery rejected them with E2002
  although its capabilities advertise `SupportsPivotUnpivot`. The gate is now
  `Capabilities().SupportsPivotUnpivot` (true for exactly SQL Server, Oracle,
  Snowflake and BigQuery). Supported BigQuery forms: aggregate aliases and
  multiple aggregates, `IN` value aliases with or without `AS`,
  `UNPIVOT INCLUDE NULLS` / `EXCLUDE NULLS`, row-value aliases with or without
  `AS` (string or INT64) and multi-column UNPIVOT. Oracle also gets
  aliased/multiple aggregates, the NULLS modifier and multi-column UNPIVOT;
  Snowflake gets the NULLS modifier and bare `IN` value aliases. New
  `ast.PivotClause.AggregateAlias`, `ast.PivotClause.ExtraAggregates`
  (`[]ast.PivotAggregate`), `ast.UnpivotClause.NullHandling`,
  `ast.UnpivotClause.ValueColumns` and `ast.UnpivotNullHandling`; quoted
  aliases and value columns keep their source delimiters when rendered.
  (#857, fixes #854)
- **More statements**: MariaDB `DELETE HISTORY FROM t [PARTITION (p, ...)]
  [BEFORE SYSTEM_TIME [TIMESTAMP | TRANSACTION] expr]` (held in
  `ast.DMLTargetFields.History`, `ast.DeleteHistoryOptions`); PostgreSQL
  `ALTER DEFAULT PRIVILEGES [FOR ROLE r] [IN SCHEMA s] GRANT | REVOKE ...`.
  (#872, #880)
- **AST metadata for faithful rendering**: `ExplainStatement` retains the
  explained statement; `ast.BatchSeparator` retains SQL Server `GO`; string
  literals retain their introducer (`N`, `X`, `B`, `_utf8mb4`, ...) and escape
  rules (`LiteralValue.DialectExtras()`, `EnsureExtras()`,
  `SetRawBackslash()`); `Identifier.QuoteStyle`, `Identifier.Quotes` and the
  statement/table/column `NameQuote` fields retain identifier delimiters.
  `AST.StatementEnds`, `AST.ExecuteSlash` / `ExecuteSlashPositions` (Oracle
  SQL*Plus `/` lines) and `AST.UnicodeIdentifiers` (PostgreSQL `U&"..."`
  spellings) record source layout for the formatter. (#867, #869, #886)
- **Dialect extension fields**: dialect-specific clauses live behind optional
  pointers so that common statements do not carry them:
  `SelectStatement.Extras` (`SelectExtras`: SELECT modifiers, INTO, LIMIT BY,
  ROWS EXAMINED, INTERPOLATE, query hints, output formats),
  `InsertStatement.Extras`, `UpdateStatement.Extras` / `DeleteStatement.Extras`
  (`DMLTargetFields`: modifiers, TOP, ONLY, extra targets, joins, OUTPUT,
  ORDER BY / LIMIT, RETURNING INTO), `FunctionCall.Extras`,
  `BinaryExpression.Extras` and `TableReference.Modifiers` (including derived
  `VALUES`). Read them through `DialectExtras()` / `DialectModifiers()`, which
  return values for read access without shared mutable stand-ins; call
  `EnsureExtras()` / `EnsureModifiers()` before writing. (#867)
- **Formatter API**: `formatter.FormatASTChecked`, `FormatStatementChecked`
  and `FormatExpressionChecked` return an error for nodes they cannot render
  faithfully; `formatter.JoinWithComments`, `JoinASTWithComments`,
  `CommentLayout`, `BatchPositions` and `StatementPositions` re-attach
  comments to formatted statements; `EnsureStatementTerminator`,
  `ExecuteSlashStatement` and `RestoreUnicodeIdentifiers` keep terminators,
  Oracle `/` lines and `U&` spellings. `gosqlx.FormatWithDialect`,
  `gosqlx.WithComments()`, `gosqlx.FormatASTChecked`,
  `gosqlx.FormatTreeChecked`, `Tree.FormatChecked` and
  `transform.FormatSQLChecked` expose the same at the higher levels.
  (#867, #884, #886)
- **MCP**: the `parse_sql` tool accepts an optional `dialect`. The hosted
  server is described by `server.json`, and tagged releases publish it to the
  MCP Registry (`publish-mcp.yml`, `docs/MCP_REGISTRY.md`). (#859, #876)

### Changed
- **Transpiling dialect-specific operators**: `^` is exponentiation in
  PostgreSQL and bitwise XOR in MySQL, MariaDB and SQL Server (recorded as
  `BinaryExpression.BitwiseXor`). Exponentiation is written `POWER(a, b)`
  outside PostgreSQL; XOR keeps `^` with explicit grouping between the MySQL
  family and SQL Server, becomes `#` in PostgreSQL, `BITXOR()` in Snowflake and
  `bitXor()` in ClickHouse, and returns an error for Oracle, SQLite and the
  generic dialect. PostgreSQL `@`, `|/` and `||/` become `ABS()`, `SQRT()` and
  `CBRT()` (an error where CBRT is missing); PostgreSQL `#` (XOR), `~`,
  `<<`/`>>`, `&`/`|` and `||` (CONCAT in MySQL/MariaDB) are rewritten into the
  target's form; `!!`, `@>`, `?`, regex `~`, SQL Server money literals
  (`$5.00`, `$5`) and Snowflake object constants (`{'a': 1}`) return an error
  in dialects without them. PostgreSQL `@` (absolute value) is always written
  as `@ x`, and `@` directly followed by operator characters (`@-@`, `@-5`) is
  rejected, as PostgreSQL lexes it as one operator. (#867, #874)
- **SQL Server row limits when transpiling**: `SELECT TOP` limits are
  rewritten across dialects (refusing `PERCENT` and `WITH TIES` where the
  target cannot express them); `LIMIT n OFFSET m` and bare `OFFSET` without
  ORDER BY add `ORDER BY (SELECT NULL)`, and `FETCH FIRST` gains the required
  `OFFSET 0 ROWS`. A LIMIT on a whole UNION/INTERSECT/EXCEPT is emitted as
  `ORDER BY ... OFFSET n ROWS FETCH NEXT m ROWS ONLY` instead of `TOP` on the
  last branch (which silently changed results). Row limits inside derived
  tables, JOIN operands and scalar subqueries are rewritten for the target
  dialect, and `WITH TIES` survives set-operation tails. (#876, #883, #887)
- **SQL Server `[top]`**: a delimited `[top]` / `"top"` is a plain name (also
  in the select list, where it was read as the TOP clause) and keeps its
  delimiters on output. (#880)
- **`gosqlx watch`** respects `--dialect`, re-validates changed files and
  formats files in place with the CLI safety checks. (#876)
- **CLI**: `lint --auto-fix` judges the fixed text; `format --no-uppercase`
  lower-cases keywords, keyword operators and built-in function keywords;
  `postgres`, `pg`, `mssql`, `tsql` and `sqlite3` are accepted by every
  `--dialect` flag; errors are printed once and usage only for flag and
  argument errors; `validate --quiet` exits silently; `validate` names stdin
  `<stdin>` and validates `GO`/`DELIMITER` scripts and files over the token
  limit statement by statement; empty and comment-only input is valid for
  `validate`, `lint` and `format`; `-o` works for `parse` and `transpile`,
  `-f`/`-o` map onto `validate`'s output flags and are rejected where
  unsupported; `format` keeps a leading byte order mark; inline SQL that
  contains `/` (`UNION/**/SELECT`, `4 / 2`) is no longer mistaken for a file
  path; the transpile dialect help is corrected. (#867, #876, #887)

### Fixed
- **Formatter fidelity**: `gosqlx.Format` and `gosqlx format` keep comments
  (a comment inside a statement moves to the line above it) and `/*+ ... */`
  hints directly after a statement's first keyword; `format -i` verifies that
  the output holds exactly the input's comments; LSP and C-binding dialect
  formatting no longer drop comments. Oracle SQL*Plus `/` execute lines are
  kept by `FormatAST`, `Formatter.Format`, `FormatWithDialect` and `gosqlx
  format` (they were dropped, and the CLI refused such scripts). PostgreSQL
  `U&"..."` identifiers keep their original spelling when formatting for
  PostgreSQL or no target (other targets get the decoded name), so names with
  escaped control characters no longer produce output that fails to
  re-tokenize. Comments next to SQL Server `GO` lines and trailing comments of
  statements written without `;` stay where they were, and `GO 2 /* c */`
  keeps both count and comment. Lower-case mode covers expression and
  built-in function keywords, and raw `JSON_TABLE`/`XMLTABLE` clauses retain
  their source case. (#867, #870, #886)
- **Format terminators**: with `AddSemicolon` and a comment anywhere in the
  input, raw-text statements (PostgreSQL `DO $$...$$`, `CREATE FUNCTION`
  bodies, Oracle `BEGIN ... END` blocks) lost their `;`, so the output no
  longer parsed or merged two statements. The comment-preserving path now adds
  terminators the same way as the plain path. (#884)
- **SQL round trips**: `SQL()`, `FormatAST` and `Transpile` preserve ALTER
  actions, grouped joins, set-operation query tails, CTE placement (a WITH
  clause before nested parenthesized set operands stays in front of the whole
  operation), standalone VALUES, JSON_TABLE/XMLTABLE literal quoting, quoted
  type names, and optimizer hints in subqueries (when the hinted SELECT cannot
  be identified, formatting fails with `ErrUnplaceableComment`). Hint
  placement uses the source dialect's lexer, so a keyword inside a string or
  quoted identifier is never a hint slot. `AST.SQL()` no longer drops
  `CREATE`/`ALTER`/`DROP SEQUENCE` statements, MERGE keeps the source's column
  alias list (`USING (VALUES ...) AS s (id, val)`), JSON/power operator
  precedence is correct, and hand-built expression trees (including hand-built
  operands inserted into parsed trees) render the parentheses they need.
  Formatting fixes MySQL join comma spacing and SELECT alias qualifiers.
  (#867, #870, #874)
- **Statement splitting**: `SplitStatements` keeps compound statements whole:
  `BEGIN ... END` blocks (trigger, procedure and function bodies, T-SQL
  `IF ... BEGIN`, `BEGIN TRY`, PostgreSQL `BEGIN ATOMIC`), `CASE ... END`,
  `IF`/`LOOP`/`WHILE`/`REPEAT` inside a block and Oracle `DECLARE`/`IS`/`AS`
  sections are no longer cut at the first inner `;`. Transaction statements
  (`BEGIN;`, `BEGIN TRANSACTION`, `BEGIN IMMEDIATE`) are not blocks, and a
  script whose blocks do not balance falls back to plain `;` splitting. Client
  batch separators are honoured and removed from the output: a `GO [n]` line
  for SQL Server, `DELIMITER` for MySQL/MariaDB and a lone `/` line for
  Oracle. Splitting follows dialect string escapes, parenthesized bodies and
  commented `GO` lines, agreeing with the parser. `ParseReaderMultiple` skips
  segments that hold only comments. (#867, #869)
- **Parser**: a T-SQL `IF ... ELSE IF ...` chain of any length is one
  statement, parsed in linear time (chains over ~100 branches hit the
  recursion limit and swallowed the next statement); MariaDB ``DELETE
  `history` FROM history`` stays a multi-table delete when formatted; MySQL
  `ANALYZE TABLE t UPDATE HISTOGRAM ...` and Oracle `ANALYZE TABLE t DELETE
  STATISTICS` are no longer read as MariaDB's `ANALYZE <statement>`;
  `GRANT ... TO [`, `TO [AppUser`, `TO CURRENT_USER(`, MariaDB `IDENTIFIED VIA
  ... USING PASSWORD(` and `COPY (` with an unclosed group return an E2002
  error instead of panicking with `index out of range [-1]`. (#872, #880,
  #881)
- **`ExtractColumns` / `ExtractColumnsQualified` no longer report SELECT
  aliases**: an unqualified name in `ORDER BY` or `HAVING` that matches a
  SELECT-list alias of the same query block is treated as the alias, not a
  column. Qualified references stay columns, and aliases never cross
  subquery, CTE or UNION boundaries. This also corrects the MCP
  `extract_metadata` / `analyze_sql` tools. (#865, fixes #849)
- **Extract performance**: `gosqlx.Extract*` and `ExtractMetadata` (and the
  MCP `extract_metadata` / `analyze_sql` tools) took exponential time on nested
  CTEs and UNION chains because CTE, set-operation and DML children were
  visited twice. Each node is now visited once; nested CTEs at depth 10 took
  about 59 s and now finish in microseconds. (#884)
- **AST walkers** (`ast.Inspect`, `Walk`, the security scanner, linter and
  table extraction) reach SELECT `TOP` and ClickHouse `ARRAY JOIN`, the
  ENGINE/ORDER BY/PARTITION BY/TTL/SETTINGS clauses of `CREATE TABLE` and
  `CREATE MATERIALIZED VIEW`, Snowflake `CLONE ... AT`, and PostgreSQL
  partition bounds. `ReleaseAST` returns the pooled nodes under standalone
  `VALUES` statements and top-level set operations. (#867)
- **Transpiler robustness**: very long operator chains (for example 490,000
  `OR` terms) no longer crash the process with an unrecoverable stack
  overflow; the operator and string-literal rewrites walk the tree
  iteratively. (#883)
- **LSP**: a negative `Content-Length` and a `didChange` range past the end
  of the document no longer crash the server; oversized messages are drained
  so framing survives; `didChange` character offsets are read as UTF-16 code
  units and CRLF line ends are respected; a panic in a request handler or in
  background diagnostics is logged and answered with `InternalError` instead
  of ending the process. The document outline no longer lists GO separators,
  and statements before a GO line no longer extend to the end of the file.
  (#867, #882)
- **CLI**: `gosqlx format --dialect sqlserver` runs the statement-count guard
  again, counting GO lines and statements that end without `;`; `lint` no
  longer reports a syntax error twice. (#867, #876)
- **Playground**: copy buttons show their "Copied" state reliably and report
  failures instead of failing silently; the WASM download progress no longer
  exceeds 100%; the Format and Transpile results no longer carry an unused
  `error_span` field. (#888)

### Performance
- **Lower-case formatting** streams into a single builder instead of copying
  and re-rendering subtrees: it went from 3.5–10x to 1.2–1.5x the cost of
  upper-case output, with 5x to 500x fewer allocations. (#870, #886)
- **`ScanSQL` tautology check** no longer allocates per candidate (1 MiB of
  `1=2` went from 50 MB to 1 MB). (#885)
- **`Transpile`** keeps most of its v1.16.0 speed despite the new
  operator-retargeting and `||`-meaning passes: the AST walks follow cached
  per-type reflection plans that skip fields which cannot hold a rewrite
  target, and cheap source checks skip the `||`, string-literal and
  identifier-requoting passes when the SQL cannot need them. Without these,
  the new passes had made a short MySQL `CREATE TABLE` to PostgreSQL take
  5.2 µs; it now takes about 2.7 µs (v1.16.0: 2.0 µs; 43 allocations, v1.16.0:
  32). Wide `OR`/`AND` chains are about 68% faster and `||` chains about 55%
  faster than without the plans. Output and errors are unchanged on 955,476
  differential cases. (#889)
- **Costs of the correctness work** (Apple M4, `-count=6`, against v1.16.0):
  the parse-stage baselines are about 6% slower with 8% fewer allocations and
  about 24% more bytes per parse, from the new AST metadata; all stay within
  the CI regression baselines.

## [1.16.0] - 2026-10-22 — Performance Audit, SQL Highlighting, Dialect-Aware LSP, Claude Code Plugin & ChatGPT App, Correctness Sweep

Covers everything merged since v1.15.0: the October 2026 performance audit
(#566) with large allocation cuts across tokenizer, parser, AST and LSP; the
batch-2/batch-3 correctness sweep (round-tripping `SQL()`, formatter and
`gosqlx format`, render-time injection hardening); new `pkg/highlight` SQL
syntax highlighting across API, CLI, LSP, WASM and playground; a fully
dialect-aware LSP; a hardened `gosqlx-mcp` HTTP server with ChatGPT app support
and a Claude Code plugin; editor-accurate positions (a tab is one column); and
pygosqlx 1.16.0 with dialect support, lint, security scan, transpile and
prebuilt wheels.
The release is source-compatible: exported signatures are unchanged apart from
additions. Runtime behaviour does change (rendered SQL, token positions, error
codes and text, parse acceptance including MySQL `||`, CLI refusals, MCP HTTP
limits), so read **Behavior changes** before upgrading.

### Behavior changes
- **Token positions match editors: a tab is one column and `Start` skips
  comments**: the tokenizer counts a tab as one column (it was four), so
  `a\tb` puts `b` at column 3. The first token after one or more comments, and
  the EOF token after a trailing comment, now start at the token itself rather
  than at the comment. Columns stay 1-based byte offsets. Parse errors, LSP
  diagnostics, semantic tokens, CLI output and the playground move
  accordingly, and error carets repeat the source line's tabs. Consumers that
  mapped columns back to text with tab width 4 must treat them as plain byte
  offsets. `Comment.Start`/`End` are unchanged. (#826, fixes #797)
- **`||` is logical OR under MySQL and MariaDB**: with the `mysql` or `mariadb`
  dialect (API, linter, CLI `--dialect`, LSP), `a = 1 || b` now parses as
  `(a = 1) OR b`, a `BinaryExpression{Operator: "OR", PipesOr: true}`, instead
  of `a = (1 || b)`. `SQL()` and the formatter write `||` back. The linter and
  the security scanner treat it as OR. Pass `parser.WithPipesAsConcat()` /
  `gosqlx.WithPipesAsConcat()` to keep concatenation (`PIPES_AS_CONCAT`).
  Transpiling a `||` concatenation to MySQL/MariaDB now emits `CONCAT(...)`,
  and a MySQL `||` OR becomes `OR` for other targets. Other dialects are
  unchanged. (#790, fixes #781)
- **Composite field access is dialect-gated**: `(expr).field` parses under
  PostgreSQL, BigQuery, `generic` and the default dialect. MySQL, MariaDB, SQL
  Server, SQLite, Oracle, Snowflake, ClickHouse and Redshift return E4001
  ("composite field access ... is not supported in <dialect>"). Array
  subscripts on parenthesized values are not gated. (#843, fixes #839)
- **L006 reports a byte column**: the column-alignment rule reports the 1-based
  byte column of a misaligned column's first character (a tab is one column),
  consistent with token and error positions. Tabs still count as 4 spaces when
  comparing alignment, so which lines are flagged is unchanged. (#840, fixes
  #830)
- **Parenthesized array operands keep their AST grouping**: `(items)[1]` now
  retains a `ParenthesizedExpression` in the subscript's `Array` field. This
  preserves arithmetic precedence and lets `(items)[1].name` round-trip without
  becoming the invalid `items[1].name`. (#834, fixes #833)
- **`gosqlx-mcp` HTTP hardening**: rate limiting now keys on the TCP peer
  address and no longer trusts `X-Forwarded-For` (which let any client evade
  limits and grow limiter memory without bound). Behind a proxy, set
  `GOSQLX_MCP_TRUSTED_PROXY_HEADER` (e.g. `CF-Connecting-IP`, as `render.yaml`
  does) or `GOSQLX_MCP_TRUSTED_PROXY_HOPS`. Limiter memory is capped with
  least-recently-seen eviction; GET (SSE) streams are capped at 4 per client,
  and a GET refused by that cap costs no rate-limit budget; JSON-RPC batches
  are charged per tool call, and a malformed non-empty body or empty batch
  costs 1. Denials are HTTP 429 with `Retry-After` and the request id (a denied
  `initialize`, alone or in a batch, keeps HTTP 200 for mcp-go clients). Oversized bodies (over
  64 KB) get 413, bodies not received within 30s get 408 or a closed
  connection on any route, idle connections close after 120s and headers are
  capped at 32 KB. Bearer tokens are compared in constant time and the
  `Bearer` scheme is case-insensitive. Tool input problems (missing, empty or
  non-string `sql`, parse/format failures, wrongly typed options) are now
  `isError` tool results naming the argument instead of JSON-RPC -32603
  internal errors, and `indent_size` must be an integer from 0 to 16.
  With neither trusted-proxy setting, `gosqlx-mcp` logs a startup warning
  that all clients behind a proxy share one bucket. The opt-in
  `GOSQLX_MCP_TRUSTED_PROXY_SECRET_HEADER`/`GOSQLX_MCP_TRUSTED_PROXY_SECRET`
  pair makes the trusted header and hops apply only to requests that carry the
  shared secret (constant-time compare); other requests are keyed by the peer
  address (see [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md)).
  New `pkg/mcp` API: `NewRateLimitMiddleware(cfg, next)`,
  `Config.TrustedProxyHeader`, `Config.TrustedProxyHops`,
  `Config.TrustedProxySecretHeader`, `Config.TrustedProxySecret`. (#831, #841,
  fixes #838)
- **MCP `format_sql` uppercases more keywords**: `uppercase_keywords: true` now
  also uppercases operator and function keywords (`AND`, `OR`, `COUNT`);
  `indent_size` affects nested blocks only, as now documented. (#823)
- **Comments now count toward `MaxTokens`**: tokens plus collected comments may
  not exceed `MaxTokens` (1,000,000). Past that the tokenizer returns the
  existing E1007 token-limit error at the comment or token that crosses the
  limit. Before, comment-only input was bounded only by `MaxInputSize`; 10 MB of
  `--\n` collected 3.4M comments and peaked at about 960 MB RSS. Pooled
  tokenizers drop a `Comments` slice whose capacity exceeds 1024 entries on
  `Reset`, and
  `ReleaseAST` does the same for `AST.Comments`. (#597, part of #566)
- **`MaxRecursionDepth` (E2007) now covers unary `+`/`-`, `NOT` and derived
  tables**: these three paths recursed outside `parseExpression`, so their
  nesting was limited only by input size. They now share its depth counter and
  `RecursionDepthLimitError` (limit 100): 99 nested unary operators or `NOT`s
  in a select list or `WHERE` parse and 100 return E2007.
  (#597, part of #566)
- **`$name` placeholders keep their text**: `$` followed by a name with no
  closing `$` used to produce a bare `"$"` placeholder and drop the name. It is
  now one placeholder token whose value is `"$name"`, matching `@name` and Oracle
  `:name`. Token counts, types and spans are unchanged, but formatter output and
  fingerprints of such queries change. `$1`, `$$...$$` and `$tag$...$tag$` are
  unaffected. (#597, part of #566)
- **Set-operation chains render in linear time**: the formatter used to copy
  the rendered left side at every level of a left-deep `UNION`/`INTERSECT`/
  `EXCEPT` chain. It now writes the chain once. Output is byte-identical; only
  time and memory change (80,000 `UNION`s: 4.1 s and 46 GB allocated -> 6 ms and
  101 MB). `Format`, `Fingerprint`, `Normalize` and `Transpile` benefit too.
  (#597, part of #566)
- **Token values reference the input (zero-copy)**: identifiers, numbers,
  comments, placeholders, bracket identifiers, dollar-quoted bodies and clean
  quoted literals/identifiers are now substrings of the input rather than
  per-token copies, and so are the AST strings built from them. Keeping any of
  them keeps the whole input string alive, so callers that cache values should
  `strings.Clone` them. `Tokenize([]byte)` copies the input once, so tokens never
  alias the caller's mutable buffer. `ExtractTables`/`ExtractColumns`/
  `ExtractFunctions`/`ExtractMetadata` (and the `Qualified` variants) and
  `schema.LoadFromDDL`/`LoadCatalogFromDDL` clone their result strings so they
  don't pin the input. `Tokenizer.Reset` and `Parser.Reset` now release the
  previous input instead of keeping it reachable from the pool. (#595, fixes
  #546 and #548; #586, fixes #552)
- **Oracle `:1` / `:name` are bind variables**: under `DialectOracle`, `:`
  followed by digits or an identifier is one `TokenTypePlaceholder` (value
  includes the colon). As a consequence, Oracle-mode `arr[1:n]` (not valid
  Oracle) now fails with "expected ], got PLACEHOLDER". Other dialects are
  unchanged. (#595, fixes #520)
- **`INSERT ... WITH ... SELECT` is accepted, and `gosqlx format` keeps leading
  CTEs**: the INSERT error for a missing source now reads "expected VALUES,
  SELECT, or WITH" instead of "expected VALUES or SELECT" (still E2002), and a
  CTE written without `AS` now reports "expected AS, got LPAREN" instead of
  "expected column name". The CLI formatter used to silently drop a leading
  `WITH` on INSERT, UPDATE and DELETE, which changed the statement's meaning;
  it now emits it. (#584, fixes #537)
- **Multi-part names and parenthesized join groups**: column references with
  three or more parts now parse in every dialect. The extra qualifiers are folded
  into `Identifier.Table` as a dotted string (for example `Table: "db.t"`), and
  `Identifier.SQL()` quotes each dotted part separately. More than five parts is
  rejected with E2004. A leading parenthesized join group in FROM is flattened
  into the statement's join chain, so its AST and `SQL()` match the flat query.
  Shapes that flattening would get wrong (a comma list after or inside a group),
  and an alias or ClickHouse `FINAL` after a group, are rejected with E4001.
  `ExtractColumnsQualified` splits a dotted qualifier at its last dot
  (`db.t.col` -> `{Schema: db, Table: t, Name: col}`). (#585, fixes #521)
- **AST visitors see the tree's own nodes**: `Children()`, `Walk` and `Inspect`
  now return pointers into the parent's slices for value-typed children (table
  references, joins, ORDER BY items, WHEN clauses, update assignments, frame
  bounds, MERGE source/target and similar) instead of heap copies. A visitor
  that mutates them now changes the AST, and the change shows in `SQL()` and the
  formatter. These pointers become invalid after `ReleaseAST`. (#588, fixes
  #557)
- **`ReleaseAST` only pools node types the parser draws from pools**:
  `Identifier`, `LiteralValue`, `BinaryExpression`, `FunctionCall`, most other
  expressions and the SELECT/INSERT/UPDATE/DELETE statements are no longer put
  back by `ReleaseAST`/`ReleaseStatements`; they become garbage. The typed
  `Put*` functions keep full semantics for hand-built trees. Nodes returned by
  `Get*` are now fully zeroed, and typed `Put*` wrappers release nested subtrees
  (for example `FunctionCall.Over`/`Filter`) instead of dropping them. (#581,
  fixes #555 and #556)
- **Schema loaders**: the PostgreSQL loader reads `pg_constraint` and now
  requires PostgreSQL 11 or later. Read-only roles now see foreign keys, and
  foreign keys into another schema are reported with the referenced table's bare
  name. Tables with no foreign keys (and MySQL tables with no indexes) carry a
  nil slice instead of an empty one, which serializes as JSON `null`. (#582,
  fixes #579; #570, fixes #565)
- **LSP `Document.Lines` is shared**: `DocumentManager.Get` returns a fresh
  `*Document` header, but its `Lines` now aliases the manager's immutable slice.
  Treat it as read-only. (#573, fixes #564)
- **`gosqlx format` renders through `pkg/formatter` and refuses output that does
  not round-trip**: the CLI's private renderer is gone;
  `cmd/gosqlx/cmd/sql_formatter.go` is now a thin adapter over
  `formatter.FormatStatement`. `SQLFormatter`, `NewSQLFormatter` and `Format`
  keep their signatures, `FormatterOptions` gains a `Dialect` field and
  `AlignColumns` is now ignored. CAST, `::`, EXTRACT, INTERVAL, ANY/ALL, tuples,
  subscripts, ARRAY, ROLLUP/CUBE/GROUPING SETS, WITHIN GROUP, set-operation
  subqueries, ON CONFLICT, RETURNING, PIVOT and ALTER TABLE used to be
  corrupted with exit 0 and now format correctly. Output layout follows
  `pkg/formatter` (CLI separators `;\n\n` / `; `, no trailing semicolon). If the
  formatted text does not re-parse, or re-parses to a different query, the
  command exits non-zero with "formatted output does not re-parse" and
  `format -i` leaves the file untouched. It also refuses output that would drop
  meaningful identifier quotes or change a string literal. With
  `--dialect mysql`/`mariadb` the output must keep exactly the input's
  double-quoted tokens, because MySQL reads `"..."` as a string:
  `WHERE name = "bob"` is refused rather than rewritten as `name = bob`, and
  `` `select` `` rather than rewritten as `"select"`. ANSI_QUOTES-style input
  (`"users"."id"`, `FROM "users"`) is formatted as before. (#599, #624)
- **`Extract*` and `ExtractMetadata` return sorted results; L006/L009 are
  deterministic**: `ExtractTables`, `ExtractTablesQualified`, `ExtractColumns`,
  `ExtractColumnsQualified`, `ExtractFunctions` and `ExtractMetadata` (and the
  MCP `extract_metadata` tool, the cbinding JSON and integrations built on them)
  came out in random map order. Strings now sort in ascending byte order and
  `QualifiedName` values by Schema, then Table, then Name. Costs about 3-15%
  ns/op on the Extract benchmarks; allocs/op are unchanged. L006 now picks the
  earliest continuation-column indent when counts tie, and the text-fallback
  path of L009 lists violations in first-seen table order. Counts, messages and
  lines are unchanged. (#618, #619, #625)
- **`Children()` of `CreateTable`, `FunctionDesc`, `TriggerExecBody` and
  `TriggerReferencing` returns pointers**: `CreateTable.Children()` returns
  `&c.Name`, `&c.Columns[i]` and `&c.Constraints[i]` instead of value copies, so
  type switches on `*ObjectName`, `*ColumnDef`, `*TableConstraint` and
  `*FunctionDesc` match and edits made inside `Inspect` or `Walk` reach the
  parent AST. Visit order is unchanged. (#617, #621)
- **Quoted identifiers that need quotes keep them on render**: `ast.Identifier`
  gains `Quoted`, set for ANSI double-quoted names. `SQL()`, `FormatAST`,
  `Normalize`, `Fingerprint` and `Transpile` output now re-quotes such
  identifiers, and CTE names and column lists, `CREATE [MATERIALIZED] VIEW` names
  and column lists and FROM/JOIN table names that are reserved words or contain
  non-identifier characters. New helpers `ast.QuoteName` and
  `ast.QuoteQualifiedName`. `SELECT "select"` used to render as
  `SELECT select`. A name quoted only for its case (`"Total"`, `"MixedCase"`)
  renders bare, so it keeps matching the alias or column list it refers to;
  the AST does not record quoting for those. Fingerprints of `"id"` and `id`
  are unchanged and still equal; only names that need quotes (such as
  `"select"`) now normalize with them. SQL Server `#temp`, Snowflake
  `@stage/path` and names with Unicode combining marks stay bare. (#611, #632)
- **Smart quotes inside ASCII-quoted tokens are content**: a string or
  identifier opened with `'` or `"` now ends only at the same ASCII quote.
  `“ ” ‘ ’ « »` inside it are kept as written instead of being read as the
  closing quote. Tokens opened with a smart quote keep their previous rules.
  (#632)
- **SQL Server table hints must be bare words**: `WITH (NOLOCK, UPDLOCK)` is
  unchanged, but `WITH (INDEX = ix)` and quoted or bracketed hints are now
  parse errors; they used to be accepted and the hint silently dropped. SQL
  Server now accepts double-quoted constraint names (`CONSTRAINT "x y"`), and
  every dialect accepts `CAST(x AS "type")`. A non-ASCII spelling such as
  `lıke` is stored as `LIKE`; the formatter keeps `WITH` in
  `WITH CHECK OPTION`; and a hand-built `MINUS` set operator renders as the
  equivalent `EXCEPT`. (#604, #632)
- **Readable-style formatting emits one trailing `;`**: with `AddSemicolon`
  (readable style, `FormatString` default) only the outermost statement ends with
  `;`. CTE bodies, `IN`/`EXISTS`/scalar subqueries, set-operation operands and
  the query of `INSERT ... SELECT` / `CREATE VIEW` no longer get an inner `;` or
  `;;`, and a set-operation chain ends with a single `;`. Compact style is
  unchanged. (#602, #631)
- **ClickHouse `SELECT ... SETTINGS ... INTO OUTFILE` is rejected**: the
  SETTINGS clause is now parsed rather than skipped, so the trailing
  `INTO OUTFILE` that used to be swallowed returns a syntax error, matching
  `SELECT ... INTO OUTFILE` elsewhere. Malformed SETTINGS lists and a bare
  `FORMAT` after SETTINGS also return syntax errors; a trailing
  `FORMAT <name>` after SETTINGS is still accepted. (#600, #631)
- **A bare `returning` alias inside an INSERT source or `UPDATE ... FROM` is
  treated as RETURNING**: while parsing an `INSERT` source query or an
  `UPDATE ... FROM` list, an unquoted `returning` is no longer taken as an
  implicit table or select alias. Quoted `returning` and aliases inside nested
  derived tables, `IN`/`EXISTS`, CTE bodies and scalar subqueries are
  unaffected. `RETURNING` is also matched case-insensitively. (#610, #623)
- **Qualified names with more than 5 parts return E2004**: dotted object names
  in FROM, DML targets and DDL (TABLE, VIEW, INDEX, USE and MySQL statements)
  are capped at 5 parts, the limit already applied to column references.
  Every caller (FROM, JOIN, INSERT/UPDATE/DELETE, CREATE, DROP, TRUNCATE,
  REFRESH, SHOW/DESCRIBE/REPLACE, USE, ClickHouse MV `TO`) reports this E2004
  rather than rewrapping it as E2002 "expected table name", and Snowflake's
  permissive `CREATE STAGE/SEQUENCE/FILE FORMAT` path now rejects such names
  instead of keeping a truncated `RawSQL`. Names of 1 to 5 parts render
  byte-identically. (#613, #627)
- **Error context windows are bounded on long lines**: `(*Error).Error()`,
  `FormatMultiLineContext` and `FormatContextWindow` clip source lines over 120
  bytes to about 60 bytes either side of the error column (UTF-8 safe, marked
  with `...`) and cap caret padding. A 100 KB single-line query used to produce
  a 205 KB E1002 string and now produces about 400 bytes. Lines of 120 bytes or
  less render byte-identically. (#615, #626)
- **Pooled tokenizers release oversized `lineStarts`**: `Tokenizer.Reset` keeps
  the backing array only up to 8192 entries (64 KiB) and otherwise replaces it
  with a 16-entry slice, so a pooled tokenizer no longer holds about 72 MB after
  an input with millions of lines. Token output, positions and errors are
  unchanged. (#614, #626)
- **Postgres schema loader reports index columns and key flags correctly**:
  `Index.Columns` is in index key order and excludes INCLUDE columns, which move
  to the new `Index.IncludeColumns`. Expression keys appear as
  `pg_get_indexdef` text instead of being dropped, and indexes on partitioned
  parents are listed. PK/UNIQUE column flags come from `pg_constraint`, so each
  column appears once, `IsUnique` is set only for a single-column UNIQUE and a
  SELECT-only role sees the same schema as the owner. `ForeignKey` gains
  `RefSchema` (empty for MySQL and SQLite). (#620, #622)
- **Named windows round-trip**: `OVER w` now renders as `OVER w` instead of
  `OVER (w)`, and `WINDOW w AS (...)` no longer repeats its name inside the
  parentheses. The non-standard `WINDOW w AS w2` is normalized to
  `WINDOW w AS (w2)`. (#608, #629)
- **LSP semantic token legend changed**: the non-standard `identifier` token
  type is replaced by the standard `variable`, which now covers table, column
  and alias names and quoted identifiers (double-quoted identifiers were
  `string` before). Function names are `function` and type names are `type`.
  Comments and placeholders (`$1`, `?`, `:name`, `@var`) are now emitted, as
  `comment` and `parameter`. AND, OR and NOT stay `keyword`. Positions are
  UTF-16 code units. Clients with custom rules keyed on the old `identifier`
  type (for example Neovim `@lsp.type.identifier` highlight links) must switch
  to `variable`. (#825)
- **pygosqlx requires Python 3.10 or later**: 3.8 and 3.9 are dropped, and
  the package metadata lives only in `pyproject.toml` (`setup.py` is a shim
  that tags platform wheels). (#851)

### Added
- **Claude Code plugin and marketplace**: `/plugin marketplace add
  ajitpratap0/GoSQLX` then `/plugin install gosqlx@gosqlx` installs the
  `gosqlx` plugin (`plugins/gosqlx/`): the hosted MCP server, five SQL skills
  (analysis, formatting, security review, linting, dialects), four slash
  commands, a read-only `sql-reviewer` agent and an opt-out PostToolUse hook
  that validates edited `.sql` files when the `gosqlx` CLI is installed.
  (#823)
- **ChatGPT app support in `gosqlx-mcp`** (OpenAI Apps SDK and MCP Apps):
  `analyze_sql` links an embedded report widget
  (`ui://gosqlx/analysis-v1.html`, `text/html;profile=mcp-app`); all tools now
  return `structuredContent` alongside the unchanged text JSON, carry
  `securitySchemes`/invocation-status metadata, and the server sends usage
  instructions. The server reports `gosqlx.Version`; `/health` reports the real tool count; the
  optional `GOSQLX_MCP_OPENAI_APPS_CHALLENGE` env var serves
  `/.well-known/openai-apps-challenge` for app verification; idle MCP sessions
  have their transport state swept 30–45 minutes after their last request
  (`SessionIdleTTL`, sweep every TTL/2) instead of living until restart, and
  session IDs are generated statelessly and redacted from transport error logs
  (#835). `Server.Shutdown(ctx)` stops the transport, and `Server.Start`
  sets read-header and idle timeouts. The `analyze_sql` widget caps long
  lists, shows failed calls as errors and avoids blocked clipboard calls. Setup:
  `integrations/chatgpt/README.md`, details: `docs/CHATGPT_APP.md`. (#823;
  #831, #835)
- **SQL syntax highlighting (`pkg/highlight`)**: `highlight.Spans(sql, opts...)`
  classifies SQL into sorted, non-overlapping byte-offset spans tagged with one
  of 13 stable categories (keyword, function, type, identifier,
  quoted-identifier, string, number, constant, operator, punctuation, comment,
  placeholder, error). It is dialect-aware via `WithDialect`, never fails
  (input after the first lexical error becomes one `error` span), and detects
  functions in call position and types in type position. Renderers: `ANSI` /
  `WriteANSI` (256-color, true color or attributes only), `HTML` / `WriteHTML`
  (classes or inline styles) and `CSS`, with `dark`, `light` and `mono` themes.
  Spans marshal to JSON. Built on top of it:
  - `gosqlx.Highlight`, `gosqlx.HighlightANSI` and `gosqlx.HighlightHTML`.
  - `gosqlx highlight [file|SQL]` (alias `hl`, reads stdin) with
    `--format ansi|html|json|css`, `--theme`, `--dialect`,
    `--color auto|always|never` (honors TTY, `NO_COLOR` and `COLORTERM`) and
    `--standalone` for a full HTML page.
  - LSP `textDocument/semanticTokens/full` uses `pkg/highlight` (see Behavior
    changes), with per-line splitting of multi-line tokens and coverage of
    every dialect keyword and all comments.
  - WASM `gosqlxHighlight(sql[, dialect])` returns spans with UTF-16 offsets;
    the gosqlx.dev playground uses it for editor highlighting.

  See [docs/HIGHLIGHTING.md](docs/HIGHLIGHTING.md). (#825; #836)
- **Dialect-aware LSP server**: the dialect from `initializationOptions.dialect`
  now drives every feature, not only semantic tokens. Diagnostics, formatting
  and document symbols tokenize and parse with the dialect's rules (MySQL
  `LIMIT 5, 10` is valid under `mysql`, `ILIKE` is reported under `mysql`);
  completion and hover add the dialect's own keywords. The server also handles
  `workspace/didChangeConfiguration` with `{"gosqlx": {"dialect": "..."}}`:
  it switches dialect without a restart, re-publishes diagnostics for open
  documents and, when the client advertises `refreshSupport`, sends
  `workspace/semanticTokens/refresh`. Invalid values fall back to `generic`, as
  in `initialize`. The default `generic` dialect keeps the previous behaviour
  for every feature. See [docs/LSP_GUIDE.md](docs/LSP_GUIDE.md#sql-dialect).
  (#828)
- **`--dialect` flag for the `parse`, `format`, `analyze`, and `lint` CLI
  commands**: dialect-specific SQL (e.g. MySQL `LIMIT offset, count`) can now be
  parsed by these commands, matching the existing `validate --dialect`. Unknown
  dialect names are rejected up front. The default remains PostgreSQL.
  `pkg/linter.Linter` gains a `SetDialect(keywords.SQLDialect)` method so the
  linter can tokenize/parse dialect-specific syntax, and `lint --security` now
  parses with the selected dialect. (#526)
- **`?` positional placeholders for MySQL, MariaDB and SQLite**: under these
  dialects a bare `?` is now a `TokenTypePlaceholder` (the bind parameter used
  by their `database/sql` drivers) instead of the PostgreSQL JSON key-existence
  operator. PostgreSQL and the other dialects keep `?`/`?|`/`?&` as JSON
  operators, and the default dialect is unchanged. (#527, fixes #522)
- **Oracle bind variables**: `:1`, `:10`, `:name` and `:new_a` parse under
  `DialectOracle` and round-trip byte-for-byte through `SQL()` and the
  formatter. Previously `WHERE id = :1` failed with "unexpected token: COLON".
  (#595, fixes #520)
- **`Tokenizer.TokenizeString(s string)` and
  `Tokenizer.TokenizeStringContext(ctx, s string)`**: tokenize a string in place
  without the `[]byte` round trip. Both return `[]models.TokenWithSpan`; token
  values reference `s`. (#595, fixes #546)
- **ClickHouse `SAMPLE` and `ORDER BY ... WITH FILL` round-trip**: `SAMPLE` now
  renders, and `WITH FILL [FROM x] [TO y] [STEP z]` is stored in the new
  `WithFillClause` instead of being skipped. (#534)
- **ClickHouse tuple/array element access with a dot** (`d.1`, `tuple.2`).
  (#535)
- **`JOIN ... USING (cols)` is kept**: stored in the new `JoinClause.Using`
  (one `*ast.Identifier` per column, `Condition` left nil) and rendered as
  `USING (c1, c2)` by `SQL()`, `pkg/formatter` and `gosqlx format`, instead of
  `ON cols`. `Children()`, `Walk` and `ReleaseAST` cover the columns, and the
  schema validator checks each one. (#603, #630)
- **Parenthesized set operations**: a derived table in FROM, JOIN or a comma
  list can be a set operation, a `WITH` query or a doubly parenthesized query,
  and a statement or set-operation operand can be written as `(query)`, e.g.
  `(SELECT 1) UNION (SELECT 2)`. New `TableReference.SetSubquery` and
  `SetOperation.LeftParenthesized` / `RightParenthesized`; parentheses that
  change meaning (`A EXCEPT (B UNION C)`) are kept on render. ORDER BY/LIMIT the
  AST cannot represent returns E4001. (#612, #630)
- **Window frame `GROUPS` unit, `EXCLUDE` clause, named-window refinement and
  `INTERVAL` qualifiers**: `GROUPS` frames and `EXCLUDE CURRENT ROW | GROUP |
  TIES | NO OTHERS` (new `WindowFrame.Exclude`) parse and render;
  `OVER (w ORDER BY z)` refines an existing window via the new
  `WindowSpec.BaseWindow`; `INTERVAL '1' DAY` and `INTERVAL '1-2' YEAR TO MONTH`
  parse into the new `IntervalExpression.Qualifier`, which fixes
  `d + INTERVAL '1' DAY` rendering as `INTERVAL '1' AS DAY`. `GROUPS` and
  `EXCLUDE` are not gated by dialect. (#608, #609, #629)
- **INSERT forms**: `RETURNING` after `INSERT ... SELECT`, `INSERT ... DEFAULT
  VALUES` (new `InsertStatement.DefaultValues`), MySQL/MariaDB `INSERT ... SET`
  (new `InsertStatement.SetSyntax`), parenthesized query sources
  (`INSERT INTO t (SELECT ...)`) and `UPDATE ... FROM` with a comma-separated
  table list. `SQL()` and `FormatAST` render `DEFAULT VALUES` and the SET form;
  `UPDATE ... FROM ... JOIN` returns E4001. (#610, #623)
- **ClickHouse table functions and parametric aggregates**: `numbers(10)`,
  `remote(...)`, `file`, `s3`, `cluster`, `generateRandom` and the
  keyword-named `url`, `merge`, `values` and `null` parse in FROM as a
  `TableReference` with `TableFunc`. `quantile(0.5)(DISTINCT x)` keeps DISTINCT
  with the argument group; DISTINCT or ORDER BY in the parameter group and a
  third paren group return E2004. A `[...]` subscript or slice directly after a
  function call (`groupArray(x)[1]`, `array_agg(x)[1]`) parses as
  `ArraySubscriptExpression` / `ArraySliceExpression`; SQL Server keeps
  `count(*) [cnt]` as an alias, and SQLite behaves as before. (#605, #606,
  #628)
- **ClickHouse `SELECT ... SETTINGS` is kept**: parsed into the new
  `SelectStatement.Settings` (`[]ast.QuerySetting`, stored on the rightmost
  SELECT of a set operation) and rendered by `SQL()` and `pkg/formatter`.
  (#600, #631)
- **Rendering of `IGNORE NULLS`, named arguments, `ON DUPLICATE KEY UPDATE` and
  `INSERT ... OUTPUT`**: `SQL()` and `pkg/formatter` (compact and readable) used
  to drop these; they now render, with `name => value` via the new
  `(*ast.NamedArgument).SQL()`. (#600, #631)
- **SQL Server table hints and PIVOT rendering**: `SQL()` renders
  `WITH (NOLOCK)`-style hints and `PIVOT`/`UNPIVOT` with the alias as
  `AS alias` (`FROM s PIVOT (...) AS p` used to render as `FROM s p`), and
  `pkg/formatter` renders hints. (#604, #632)
- **`ALTER TABLE` rendering in `pkg/formatter`**: `FormatStatement` and
  `FormatAST` render ALTER TABLE operations (ADD/DROP COLUMN, RENAME,
  ADD/DROP CONSTRAINT, ALTER COLUMN ...) instead of the bare token `ALTER`.
  (#599, #624)
- **New schema fields**: `db.Index.IncludeColumns` and `db.ForeignKey.RefSchema`
  (see Behavior changes). (#620, #622)
- **`ast.FieldAccessExpression`**: represents composite-field selection with a
  traversable base expression, field name, quote flag and source position.
  (#834, fixes #833)
- **Table-function column alias lists and `WITH ORDINALITY`**: FROM and JOIN
  table functions accept `AS g(a, b)`, and PostgreSQL also accepts
  `WITH ORDINALITY` with or without an alias list
  (`unnest(arr) WITH ORDINALITY AS t(elem, n)`). They are exposed as
  `ast.TableReference.ColumnAliases` (`*ast.ColumnAliasList`) and
  `TableReference.WithOrdinality`, plus the new
  `dialect.Capabilities.SupportsCompositeFieldAccess`. `SQL()` and the
  formatter round-trip them. (#843, fixes #839)
- **`WithPipesAsConcat` options, `ast.BinaryExpression.PipesOr` and
  `dialect.Capabilities.PipesAsLogicalOr`** (see Behavior changes). (#790)
- **`gosqlx.LintWithDialect(sql, dialect)`**: runs the full built-in rule set
  with a per-dialect cached linter, so AST rules also run on SQL that parses
  only in that dialect. Unknown dialects return `ErrUnsupportedDialect`. (#780)
- **pygosqlx 1.16.0: dialects, lint, security scan and transpile**: `parse`,
  `validate`, `validate_detailed`, `format` and the `extract_*` functions take
  an optional `dialect=` argument (for example `dialect="sqlserver"`), and
  `pygosqlx.dialects()` lists the supported names. An unknown dialect raises
  `UnsupportedDialectError`, which is also a `ValueError`. New
  `pygosqlx.lint()` runs the `gosqlx lint` rule set (L001-L010, optional
  `dialect=` and `max_line_length=`), `pygosqlx.security_scan()` returns typed
  SQL injection findings with severity counts, and
  `pygosqlx.transpile(sql, from_dialect, to_dialect)` converts SQL between
  dialects. libgosqlx gains the `gosqlx_*_dialect` variants and
  `gosqlx_lint`, `gosqlx_security_scan`, `gosqlx_transpile` and
  `gosqlx_dialects`; each returns a JSON string the caller frees with
  `gosqlx_free`. The existing exports are unchanged. `transpile()` raises the
  new `TranspileError` when SQL cannot be parsed or rewritten, and results
  come back as the `LintResult`/`LintViolation` and
  `SecurityScanResult`/`SecurityFinding` dataclasses. (#850)
- **pygosqlx prebuilt wheels and PyPI release pipeline**: wheels bundle the
  native library for Linux x86_64/aarch64 (`manylinux_2_17`), macOS
  x86_64/arm64 (13+) and Windows AMD64, and are tested on Python 3.10-3.14.
  pygosqlx is now versioned in lockstep with GoSQLX (it was 0.2.0), and each
  GoSQLX release tag publishes the matching version to PyPI through Trusted
  Publishing (`.github/workflows/pygosqlx-release.yml`), starting with
  `pip install pygosqlx==1.16.0`.
  On a platform with no prebuilt wheel, installing from the sdist now fails
  with an error unless the native library has been built first, instead of
  installing a package that cannot load; set `PYGOSQLX_ALLOW_MISSING_LIB=1`
  to install anyway and supply `GOSQLX_LIB_PATH` at runtime. (#851, #852)
- **`rules.CoreRules` / `rules.DefaultCoreConfig`** (new package
  `pkg/linter/rules`): the core L001-L010 rule set, defined once and shared by
  `gosqlx lint`, `gosqlx action`, the MCP `lint_sql` tool, the C binding's
  `gosqlx_lint` and `gosqlx.Lint`. Each keeps its existing settings and
  output; `CoreConfig` covers the L003, L004 and L005 limits. (#853)

### Changed
- **`tokenizer.NewWithKeywords` no longer consults its keyword table**: the
  tokenizer's keyword field was never read, so it was removed. `NewWithKeywords`
  keeps its signature and nil check. `keywords.Conflicts()` now reflects only
  explicit `keywords.New` calls, because parsing no longer calls it. (#595,
  fixes #550)

### Fixed
- **PostgreSQL composite-returning function queries parse correctly**:
  `(get_item(payload)).name` and `(get_item(payload)).*` retain their base
  expression in a new `ast.FieldAccessExpression`, including quoted field names
  and chained field/subscript access. SQL rendering, AST traversal, extraction,
  security scanning and expression release preserve the nested expression.
  Direct `JOIN LATERAL get_item(t.payload) AS f` references now parse their
  arguments under the same dialect gate as FROM table functions. Any keyword,
  reserved ones included, can follow the dot (`(a).order`, `(f(x)).from`), as
  in PostgreSQL, and renders unquoted. Composite access is dialect-gated (see
  Behavior changes). (#834, fixes #833; #843, fixes #839)
- **Arithmetic and `||` on the right of a comparison or LIKE/ILIKE/REGEXP
  pattern parse**: `WHERE a = 1 + 2` failed with "expected statement, got
  PLUS". Comparisons still do not chain. (#734, fixes #596)
- **Pooled and zero-value parsers report the default capabilities**:
  `GetParser().Capabilities()` and a literal `&parser.Parser{}` returned
  all-false capabilities instead of matching `NewParser()`. (#735, fixes #590;
  #789, fixes #784)
- **Oracle `CONNECT BY` accepts general expressions**: `PRIOR` is a prefix
  operator, so `CONNECT BY PRIOR id = parent_id + 1` parses. A column named
  `prior` is still an identifier. (#791, fixes #783)
- **Snowflake `VariantPath` renders**: `WHERE src:a = 1` came out as
  `WHERE : = 1` from `SQL()` and the formatter. Keys that are not bare words
  are double-quoted. (#786, fixes #782)
- **Lower- and mixed-case `CROSS JOIN`, `FULL JOIN` and `GROUPING SETS`
  parse**, so formatter output with lower-case keywords round-trips. (#844,
  fixes #842)
- **Playground Lint and Analyze**: Lint runs all 30 rules (it ran 3, and the
  tab always reported clean SQL), Analyze reports a parse error instead of
  scoring unparseable SQL, security findings and optimization suggestions are
  listed, and the editor marks parse errors. (#780, fixes #737, #738, #739,
  #758; #796)
- **`gosqlx.Version` and `gosqlx --version` report the release version**:
  v1.15.0 still reported 1.14.0, and so did the MCP server info and `/health`.
- **`gosqlx_version()` double free in the C binding**: it returned a cached,
  process-wide pointer although the binding documents every result as
  caller-owned, so the second `pygosqlx.version()` call in a process freed it
  again and aborted with "pointer being freed was not allocated". It now
  returns a fresh string on every call; free it with `gosqlx_free`.
  `pygosqlx.__version__` reports the packaged version, and editable installs
  work with current setuptools. (#847)
- **LSP `serverInfo.version` and release binaries report the real version**:
  the LSP server reported a hard-coded `1.0.0` in `serverInfo.version` and now
  reports the library version. The `gosqlx` binary bundled with the VS Code
  extension prints the release tag from `gosqlx --version`; set the CLI
  version at build time with
  `-ldflags "-X github.com/ajitpratap0/GoSQLX/cmd/gosqlx/cmd.Version=<version>"`.
  GoReleaser no longer passes a `-X main.version` flag that the example
  binaries ignored. (#846) An unstamped CLI now reports `gosqlx.Version`, so
  the CLI and library versions cannot drift, and `release.yml` fails a tag
  that does not match `gosqlx.Version`. (#853)
- **Tokenizer pool no longer leaks dialect state**: a tokenizer whose dialect was
  changed via `SetDialect` (e.g. by `validate --dialect mysql`) is now restored to
  the default (PostgreSQL) dialect when returned to the pool via `PutTokenizer`.
  Previously `Reset` did not clear the dialect/keywords, so a later
  `GetTokenizer` caller could receive a tokenizer configured for the wrong
  dialect and silently mis-parse. The restore lives in `PutTokenizer` (the pool
  boundary), not `Reset`, because `Reset` also runs at the start of every
  `Tokenize` call where the configured dialect must persist. The keyword table is
  rebuilt only when a non-default dialect was configured, so the common path is
  unaffected. (#525)
- **Parentheses in expressions are preserved**: `(a = 1 OR b = 2) AND c = 3`
  used to re-render as `a = 1 OR b = 2 AND c = 3`, which changed the predicate.
  The parser now keeps grouping in a new `ast.ParenthesizedExpression` node.
  (#532, fixes #519)
- **`IS NOT NULL` no longer renders as `IS NULL`**, and ClickHouse parametric
  aggregates keep their parameter group in `SQL()`
  (`quantileTDigest(0.95)(value)` stayed `quantileTDigest(value)`). (#529,
  fixes #530; AST half of #531)
- **`gosqlx format` keeps ClickHouse parametric aggregate parameters**: the CLI
  renderer also dropped the `(params)` group. (#583, fixes #531)
- **`gosqlx format` no longer panics on `NOT EXISTS (subquery)`**. (#591, fixes
  #587)
- **Numeric window-frame offsets are kept**: `ROWS BETWEEN 1 PRECEDING AND
  CURRENT ROW` rendered as `ROWS BETWEEN PRECEDING AND CURRENT ROW` in `SQL()`,
  `pkg/formatter` and the CLI. The CLI also stopped adding `BETWEEN` to a
  single-bound frame. (#592, fixes #589)
- **`INSERT INTO t (cols) WITH c AS (...) SELECT ...` parses** in every
  dialect (it failed with E2002 "expected VALUES or SELECT, got WITH"). A `WITH`
  is also no longer dropped from a CTE query whose body is a chain of two or more
  set operations. (#584, fixes #537)
- **MySQL three-part identifiers and parenthesized join groups parse**: SHOW
  CREATE VIEW output such as `` `sakila`.`city`.`city` `` and `FROM ((a JOIN b
  ON ...) JOIN c ON ...)` is accepted. (#585, fixes #521)
- **Schema loaders**: PostgreSQL composite foreign keys are no longer
  cross-multiplied, same-named constraints on different tables stay separate,
  partition clone constraints are skipped, and quoted index column names decode
  exactly. The MySQL foreign-key join also matches on table name. (#582, fixes
  #579)
- **Schema loaders no longer deadlock or return empty tables**: a `*sql.DB` with
  `MaxOpenConns=1` used to deadlock and a pooled SQLite `:memory:` database
  returned tables with no columns, because cursors were nested. SQLite table
  names are passed as bound parameters, so names containing quotes or
  backslashes load, and PostgreSQL PK/UNIQUE flags no longer leak between
  tables that share a column name. (#570, fixes #565)
- **AST release-path defects**: `PutSelectStatement` no longer releases a
  derived-table subquery twice through `Joins[i].Left`, which could make two
  later `GetSelectStatement` calls return the same object. Pooled expression
  nodes no longer carry stale fields. (#581, fixes #555)
- **Long comment runs no longer grow the stack**: the tokenizer skips
  consecutive comments in a loop instead of recursing once per comment. (#597)
- **`NOT EXISTS (subquery)` rendered as `NOT (EXISTS (...) NOT )`**, which failed
  to re-parse with E2002. `SQL()`, `FormatAST` and `FormatString` now render
  `NOT EXISTS (...)`; the AST shape is unchanged. (#601, #632)
- **Table-function arguments in FROM were dropped on render**:
  `generate_series(1,10) AS g` came out as `generate_series g`. `SQL()` and
  `pkg/formatter` now render the call for PostgreSQL, Snowflake, BigQuery and
  ClickHouse table functions, and `transform.ReplaceTable` renames
  table-function references. (#607, #628)
- **Bogus context in 15 parser errors**: nine E2002 and six E2004 sites passed
  an explanatory sentence as the SQL source, so `Error()` printed it as line 1
  of the user's query. The context is now empty and the sentence is the
  error's `Hint`; code, message and position are unchanged. The BETWEEN, LIKE,
  REGEXP and IN-subquery operand wrappers likewise stop printing a fake
  `1 | )` snippet and keep the inner error as `Cause`. (#616, #627)
- **`gosqlx format` dropped or mangled constructs** (see Behavior changes):
  `JOIN ... USING` printed `ON LIST`, and WINDOW, INTERVAL, `UPDATE ... FROM` and
  `DEFAULT VALUES` were lost. (#599, #603, #608, #609, #610, #624)
- **Readable-style output that did not re-parse**: inner `;` and `;;` removed
  (#602, #631); readable-style re-parse failures over the testdata corpus fell
  from 36 to 6.
- **Tokenizer error locations point at the offending construct**: an
  unterminated dollar-quoted string (`$$`/`$tag$`) and an unterminated SQL
  Server `[identifier]` now report their opening delimiter instead of the end of
  input, and a double-quoted identifier broken by a newline now reports its
  opening quote on the correct column. These errors, invalid escape sequences
  (which point at the character after the backslash) and `StringLiteralReader`
  errors now use the same rule as token spans: 1-based line, 1-based byte
  column, a tab counting as one column. Before, they used internal rune counts,
  so the column drifted after multibyte characters and could be 0, and a dollar
  quote could report the wrong line. The two errors with no position
  (`keywords cannot be nil`, input too large) report column 1 instead of 0.
  Error codes and messages are unchanged. (#827, follows #826)
- **Dialect lists now agree everywhere**: the `--dialect` help on `parse`,
  `format`, `analyze`, `lint` and `validate`, the CLI's unknown-dialect error,
  config-file validation, the MCP `validate_sql` schema, the playground WASM
  bridge, the GitHub Action and the VS Code `gosqlx.dialect` setting all list or
  accept the same 11 names: `generic`, `postgresql`, `mysql`, `mariadb`,
  `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`,
  `clickhouse`. Before, help listed 7, the error omitted `generic` and
  `clickhouse`, `pkg/config` rejected `generic`, `bigquery`, `redshift` and
  `clickhouse`, and the VS Code setting offered 6 (and suggested `mysql` for
  `mariadb`). The Go lists derive from the new `keywords.DialectNames()`, and a
  test checks the VS Code extension and the example configs and READMEs against
  it. Names stay case-sensitive in the CLI. `transpile --from/--to` keep their
  own list of transpilable dialects. (#829)

### Performance
Numbers are quoted from each PR (benchstat on an Apple M4 unless stated; the
#597 figures are single before/after measurements).
- **Linear tokenizer position tracking**: line/column lookup no longer rescans
  from the start of the line for every token, which made long single-line input
  quadratic. `LargeSQL_100KB` 20.6 ms -> 1.96 ms, `VeryLargeSQL_1MB` 1755 ms ->
  21.8 ms, `LargeInClause` 4.87 ms -> 136 us; allocs/op unchanged. Also adds
  ASCII fast paths for keyword and identifier scanning and a counted token-slice
  capacity. (#577, fixes #544, #545, #547, #549)
- **Zero-copy token values**: tokenizer allocs/op drop 88-93%
  (`Tokenizer/ComplexSQL` 120 -> 14, `MediumSQL_10KB` 2823 -> 203,
  `LargeSQL_100KB` 28139 -> 1988) and gosqlx parse allocs/op drop 37-66%
  (`Parse_ComplexQuery` 193 -> 74). B/op rises 1-6% on the tokenizer, and
  `Tokenize_SimpleQuery` on the `[]byte` path is about 3% (11 ns) slower. (#595,
  fixes #546)
- **Escape-free quoted literals are substrings**: quote-heavy inputs go from
  400+ to 2 allocs/op and run 31-56% faster; `TokenizeString/ComplexSQL` 13 -> 5
  allocs/op. The unused global buffer pool is gone. (#595, fixes #548)
- **Dialect-aware entry points use the pools**: `ParseBytesWithDialect`
  21.8 us / 70 allocs -> 4.06 us / 28 allocs (the same as `ParseBytes`),
  `ParseTree` with a dialect 22.0 us -> 1.25 us, `SetDialect` 35.6 us / 76
  allocs -> 0 allocs, `transpiler.Transpile` 20.2 us -> 1.69 us and
  `transform.ParseSQLWithDialect` 35.9 us -> 0.84 us. (#595, fixes #550)
- **Allocation-free parser preprocessing**: keyword classification and
  compound-token expansion no longer allocate. Parser allocs/op drop 20-50%
  (`SimpleSelect_1000_Columns` 2020 -> 1018, `SELECT_Complex` 198 -> 114), and
  qualified identifiers and clause parsing lose an allocation each. (#578, fixes
  #551, #553, #554)
- **Parser-owned preprocess buffer**: `ParserSimpleSelect` 9 -> 7 allocs/op and
  1696 -> 816 B/op, `ParserComplexSelect` 22 -> 20 allocs/op (-64% B/op).
  (#586, fixes #552)
- **Writer-based `SQL()` serialization**: a statement renders into one pooled
  buffer. `BenchmarkSQL/7line` 57 -> 1 allocs/op and `15line` 122 -> 1, about
  3x faster; output is byte-identical. (#575, fixes #558)
- **`Children()` stops heap-copying nodes**: `Inspect` 47 -> 26 allocs/op and
  3216 -> 928 B/op, `Lint/Realistic` 728 -> 580 allocs/op, `Extract*` 20-45%
  fewer allocations. (#588, fixes #557)
- **Cheap `PutExpression` after large lists**: the work queue is cleared only to
  its high-water mark. `PutLeafAfterBigList` 2995 ns -> 19 ns. (#581, fixes
  #555)
- **`ExtractMetadata` in one AST pass**: 114 -> 24 allocs/op, 8264 -> 2208 B/op,
  about 2.4-2.8x faster. (#572, fixes #561)
- **`SplitStatements` slices the source**: 855 -> 1 allocs/op, 49.3 -> 6.4 KiB/op
  and 32-41% faster on a 200-statement script. (#569, fixes #559)
- **`gosqlx.Lint` builds its rule set once**: `Lint/Tiny` 169 -> 137 allocs/op.
  L015 no longer upper-cases the whole input (1 -> 0 allocs/op, 96 KiB -> 0 B on
  ~100 KB of SQL). (#568, fixes #562)
- **AST and parser release in batch helpers**: `ValidateMultiple`,
  `ParseMultiple` (error paths), `Analyze`, `Transpile` and the `transform` parse
  helpers return ASTs and parsers to their pools, so pool Get/Put counts balance.
  (#571, fixes #560)
- **`ScanSQL` literal prefilters**: regexes whose required literals are absent
  are skipped. `ScanSQL` 26.9 us -> 4.7 us (-82%) and malicious-input benchmarks
  56-90% faster, with identical findings. (#574, fixes #563)
- **LSP splits each document once per request**: `BuildDiagnostics` on 10,000
  lines 789 MiB / 512 ms -> 1.2 MiB / 6.8 ms, `Hover` 5296 B / 9 allocs -> 368 B
  / 5 allocs, `SignatureHelp` 3535 B / 50 allocs -> 224 B / 4 allocs, and
  `sendMessage` writes each frame once (11 -> 7 allocs). (#573, fixes #564)
- **Schema loaders batch their queries**: `Load` runs 4 statements instead of
  3N+1. SQLite at 100 tables: 16.7K -> 9.9K allocs/op, 679 -> 250 KiB/op,
  3.59 -> 1.92 ms. (#570, fixes #565)
- **Linear inline-comment detection**: 1 MiB of spaces followed by 20,000
  comments tokenizes in 9.8 ms instead of 10.3 s. (#597)
- **Performance baselines refreshed**: `performance_baselines.json` re-measured
  on 2026-10-13. Baselines are now about 2.5x the Apple M4 median, because
  GitHub's ubuntu-latest runners measure about 1.5-3.2x slower than M4 on these
  queries (up to ~3.2x), so a 1.5x baseline would fail CI's slowest runs. (#566)
- **Qualified-name parsing is linear**: `parseQualifiedName` collects up to 5
  parts in a stack array and joins them once instead of concatenating per part.
  A 64 KB `a.a.a...` chain went from 66 ms and 1.17 GB (and parsed) to 8 ms and
  10.5 MB (E2004); `allocs/op` on 3- and 5-part names fell 10% and 25%. (#613,
  #627)
- **Long error lines are cheap to render**: error context uses a bounded line
  scan. Long-line `Error()` went from 49 us / 937 KiB to 1.4 us / 1.3 KiB per
  op, and the context-format benchmarks are about 20% faster. (#615, #626)
- **Measured costs of batch-3 correctness fixes**: `ast.Identifier` grows from
  48 to 64 bytes for the `Quoted` flag, raising parser B/op by about 4-6%, and
  rendering with name quoting makes `SQL()` about 8% slower with unchanged
  allocations (#611, #632). `TableReference` grows from 128 to 136 bytes for
  parenthesized set operations: `BenchmarkParserSimpleSelect` +4.8% and
  +16 B/op (#612, #630). Reallocating `lineStarts` per call on very large
  inputs adds about 2.4% B/op above roughly 410 KB (#614, #626). Sorted
  `Extract*` results cost 3-15% ns/op on the Extract benchmarks (#618, #625).

### Security
- **Render-time SQL injection closed**: quoted names and some literal and
  keyword values were written into rendered SQL verbatim, so
  `SELECT 1 AS "a; DROP TABLE x; --" FROM t` came back from `gosqlx.Format`,
  `SQL()`, `Normalize` or `Transpile` as two statements. Every name position
  (SELECT, table, derived-table, JOIN, PIVOT, UPDATE/DELETE and MERGE aliases,
  window names, DML targets and column lists, DDL names, constraint and
  function names, data types) is now quoted when it is not a plain
  identifier or is reserved. INTERVAL, PRAGMA, table-hint and PIVOT values are
  escaped, and the formatter's `-- UNSUPPORTED:` comment covers every line.
  Keyword fields (join type, set operator, DROP object type, interval unit,
  constraint, partition, ALTER, MERGE, frame and lock types, FK actions,
  FETCH, SAMPLE, table options, view `WITH` option, SHOW kind) are checked
  against exact allow-lists; a hand-built value outside its list is dropped
  or rendered so that the output fails to parse, never as an extra statement.
  Found by the batch-3 adversarial review and validated with hostile-name and
  AST-mutation fuzzing across all dialects. (#632)
- **Bounded input-driven work**: comment counts, nesting depth for unary
  operators, `NOT` and derived tables, comment runs and set-operation rendering
  are now bounded or linear (see **Behavior changes**). These were found by the
  pre-merge security review. (#597)
- **Tokenizer CPU-DoS on long single lines fixed** by linear position tracking.
  (#577, fixes #544)
- **Code-scanning and Dependabot alerts**: every GitHub Actions `uses:` is pinned
  to a commit SHA, workflows default to read-only permissions, install commands
  use pinned versions or lockfiles, blog slugs are validated (3 XSS alerts),
  Docker base images are pinned by digest, and OpenTelemetry v1.47.0,
  `filippo.io/edwards25519` v1.1.1 and `golang.org/x/sys` v0.49.0 are picked up.
  (#567)
- **Scanner descends into table-function arguments**: `url(...)`, `file(...)`
  and similar ClickHouse table functions are detected as out-of-band access
  (also via a `FROM|JOIN <fn>(` pattern), and the scanner descends into array
  subscripts and slices so `pg_sleep(5)[1]` is not a bypass. The check is
  dialect-agnostic by design. (#605, #607, #628)
- **Scanner walks nested set-operation trees**: `checkUnionInjection` handles
  right-nested and parenthesized `UNION`/`EXCEPT` trees, so
  `x UNION (SELECT ... FROM pg_user UNION ...)` is no longer missed after
  parenthesized set operations became parseable. (#612, #630)
- **ANSI highlighting neutralizes terminal control characters**: an ESC or
  other control character inside a string literal or comment could inject
  OSC/CSI sequences when highlighting untrusted SQL. C0 controls other than
  tab/LF/CR are shown as Unicode control pictures (ESC becomes U+241B), DEL as
  U+2421, and C1 controls and invalid UTF-8 as U+FFFD. HTML output was already
  escaped. (#836)
- **`gosqlx-mcp` no longer logs session IDs**: transport error paths reachable
  by an unauthenticated response-shaped POST logged the client-supplied
  `Mcp-Session-Id`. Non-allowlisted error arguments are now redacted and
  generated IDs scrubbed, and the stateless session-ID manager is pinned so
  terminated IDs are never retained. (#835)
- Dependency patches: certifi 2026.10.19 (CI Sentry script) and markdown-it
  14.3.3 (VS Code extension). (#837)

### Internal
- CI: claude-code-action v1, fork-PR review skip, Scorecard v2.4.4 and a valid
  glama-sync workflow (#536, #538, #539, #540); `.gitattributes` enforcing LF
  line endings for golden fixtures (#594).
- Website and playground: the playground WASM is built during deployment,
  revalidated by browsers and no longer committed (#543, #580).
- Docs: the CHANGELOG restored after the #526 merge emptied it (#593).
- Website and docs: gosqlx.dev redesign (design tokens, light-mode parity,
  type scale, home, docs IA and navigation, compare and benchmarks pages),
  SEO/a11y/performance passes, /changelog with one page per release, llms.txt
  and raw-markdown alternates, and a reproducible competitor benchmark harness
  (`benchmarks/compare`, #719) feeding the site. (#687-#832)
- CI: VS Code extension publishes with Entra ID OIDC (#685, #686), website CI
  and Lighthouse budgets, weekly claims-drift check, Vercel preview opt-out
  with `[vercel skip]` (#821, #832), and internal review/plan files untracked
  (#822). Testcontainer startup in the schema loader tests is bounded by the
  test deadline, so a slow image pull skips instead of failing the package
  (#837).
- Docs: README rewrite with a compile-checked quickstart, refreshed pkg.go.dev
  docs for ParseTree (#713), all 30 lint rules documented (#785), the CHANGELOG
  1.0.0 upgrade guide and 1.9.1 entry (#824); `Server.Start`/`Server.Handler`
  document that they do not apply `RateLimitMiddleware`, and
  `docs/CHATGPT_APP.md` explains that ChatGPT users share OpenAI's per-IP limit
  (#841).
- CI: a Python Bindings workflow tests pygosqlx and the raw ctypes ABI on
  Linux and macOS with Python 3.10 and 3.13 (#847); `release.yml` pins the
  GoReleaser current and previous tags to the `v*` series so `pygosqlx-v*`
  tags cannot truncate the Go release changelog (#851), and the previous-tag
  lookup skips the floating Marketplace `v1` tag (#852); `vscode-publish.yml`
  stamps the tag version into the bundled binary and its smoke test fails if
  `--version` does not match, and the README quickstart job pins the latest
  tagged release explicitly (#846).
- Docs: new gosqlx.dev pages for Syntax Highlighting, the ChatGPT App,
  Upgrading GoSQLX (migration guide) and the `highlight` package API reference;
  `docs/api/lsp.md` documents semantic tokens and runtime dialect changes via
  `workspace/didChangeConfiguration`; `docs/api/linter.md` documents
  `Linter.SetDialect` and `gosqlx.LintWithDialect`; `MCP_GUIDE.md` states that
  `Server.Start`/`Server.Handler` apply no rate limiting unless wrapped in
  `NewRateLimitMiddleware` and that `lint_sql` runs only L001-L010; the
  migration guide and VS Code extension changelog gain their missing v1.15.0
  sections; `models.Location` documents byte columns and UTF-16 LSP
  conversion. (#848) The README describes `bigquery` and `redshift`
  accurately: generic keyword set plus some dialect-gated grammar. (#853)

## [1.15.0] - 2026-07-30 — Tree API, ClickHouse 100%, Oracle Gaps, Correctness Sweep

Covers everything merged between v1.14.0 and the October 2026 performance
audit: the high-level `Tree` API, ClickHouse at 83/83 of the QA corpus, Oracle
gaps, and two architect-review correctness sprints (#517, #518). Exported
signatures are unchanged apart from additions; read **Behavior changes**
before upgrading.

### Behavior changes
- **Linter rules inspect nested queries**: 14 built-in rules moved to `ast.Walk`
  and 6 more were reinforced, so violations inside subqueries and CTEs are now
  reported. Expect more findings on nested SQL. (#517)
- **Structured parser errors**: 37 `fmt.Errorf` sites in the parser now return
  structured `*errors.Error` values with position and code, and context
  cancellation returns `ctx.Err()` directly so `errors.Is(err,
  context.Canceled)` works. `*errors.Error.WithX` methods now copy instead of
  mutating the receiver. Legacy `Parse`-family functions wrap the
  `ErrSyntax`/`ErrTokenize`/`ErrTimeout`/`ErrUnsupportedDialect` sentinels.
  (#517, #518)
- **`parser.ValidateBytes("")` returns an error**, matching
  `gosqlx.Validate("")`. Snowflake stub statements (`USE`, `COPY INTO`, `PUT`,
  `GET`, `LIST`, `REMOVE`, `CREATE STAGE/STREAM/TASK/PIPE/...`) are now
  `*ast.UnsupportedStatement` instead of `*ast.DescribeStatement`. (#511)

### Added
- **High-level `Tree` API in `pkg/gosqlx`**: `ParseTree(ctx, sql, opts...)`
  returns an opaque `*Tree` with typed walkers (`WalkSelects`, `WalkInserts`,
  `WalkUpdates`, `WalkDeletes`, `WalkCreateTables`, `WalkJoins`, `WalkCTEs`,
  `WalkFunctionCalls`, `WalkIdentifiers`, `WalkBinaryExpressions`, generic
  `WalkBy[T]`), `Tree.Rewrite` and `Tree.Clone`. `FormatTree`/`FormatAST` format
  without re-parsing. Functional options `WithDialect`, `WithStrict`,
  `WithTimeout`, `WithRecovery` and `WithMaxBytes` replace the combinatorial
  `ParseWith*` helpers, which remain. `ParseReader`/`ParseReaderMultiple` read
  from an `io.Reader`, bounded by `WithMaxBytes`; `errors.Is(err,
  gosqlx.ErrTooLarge)` matches when the limit is exceeded. (#517, #518)
- **Dialect-aware `gosqlx.SplitStatements(sql, dialect)`**: splits a script on
  top-level `;`, honouring PostgreSQL dollar quoting and E-strings, nested block
  comments, MySQL backticks and SQL Server brackets. (#518)
- **One-call `gosqlx.Lint`, `gosqlx.Analyze` and error helpers**: `Lint(sql)`
  runs all 30 built-in rules, `Analyze(sql)` reports basic optimization hints and
  query complexity, and `ErrorCode`, `ErrorLocation` and `ErrorHint` unwrap
  structured error details through `fmt.Errorf` wrapping. (#512)
- **`pkg/sql/dialect`**: typed `Dialect` and a `Capabilities` struct with
  feature flags, exposed through `Parser.DialectTyped()`,
  `Parser.Capabilities()` and `Parser.Is<Dialect>()` helpers. (#517, #518)
- **`.gosqlx.yml` linter configuration (`pkg/linter/config`)**: YAML loader
  with rule enable/disable, severity overrides and ignore globs. (#517)
- **`keywords.Conflicts()`**: reports keyword registrations that collide across
  dialects; 11 silent conflicts were resolved. (#517)
- **`ast.UnsupportedStatement` and `AST.HasUnsupportedStatements()`**: parse-only
  Snowflake stubs are now their own node type, and the formatter emits
  `-- UNSUPPORTED: <raw SQL>` for them instead of corrupt SQL. (#511)
- **`EXTRACT(field FROM expr)`** parses. (#511)
- **ClickHouse at 83/83 of the QA corpus**: `ARRAY JOIN` / `LEFT ARRAY JOIN`
  (new `ArrayJoinClause`), scalar CTEs (`WITH <expr> AS <name>`),
  `CREATE MATERIALIZED VIEW` with `ENGINE`/`TO`, `CREATE TABLE ... AS <source>
  ENGINE = ...`, numeric `SAMPLE` arguments with `OFFSET`, and `LIMIT offset,
  count`. (#513)
- **Named `WINDOW` clause** (SQL:2003): `WINDOW w AS (PARTITION BY a ORDER BY
  b)`. (#513)
- **Oracle compatibility**: `ROWNUM`/`ROWID`/`LEVEL`/`SYSDATE` pseudo-columns
  with implicit aliases, `PIVOT`/`UNPIVOT` `IN` lists with `AS` aliases, and
  backslashes treated literally in string literals outside MySQL/PostgreSQL.
  (#513)
- **`SQL()` for `PragmaStatement`, `ShowStatement`, `DescribeStatement` and
  `ReplaceStatement`**. (#513)
- **`ast.PoolLeakCount()`**: counts work-queue entries dropped while releasing
  expressions. (#517)

### Changed
- **Deprecations**: `pkg/sql/monitor` is deprecated in favour of `pkg/metrics`.
  The legacy parser APIs `Parse([]token.Token)`,
  `ParseFromModelTokensWithPositions` and `ConversionResult.PositionMapping` are
  scheduled for removal in v2.0. (#511)
- **`pkg/sql/ast` source split**: `ast.go` and `pool.go` were split into
  statement, expression, clause and release files. No declarations changed.
  (#518)

### Fixed
- **Pool leaks**: `PutSelectStatement` released only some pooled fields, large
  `IN` lists overflowed the `PutExpression` work queue, and subqueries inside
  `IN`/`EXISTS`/`ANY`/`ALL`/array constructors were never released. (#517,
  #518)
- **`Children()` coverage**: 14 AST node types returned no children despite
  holding nodes, so `Walk`/`Inspect` skipped them. (#517)
- **LSP**: statement dispatch uses a type switch instead of `%T` string matching,
  and `documentSymbol` returns real ranges instead of line 0 to EOF. (#517)
- **Oracle and ClickHouse parsing**: `CONNECT BY` / `IS NULL` is no longer
  misread as a CTE, `SETTINGS` and numeric `SAMPLE` are no longer consumed as
  table aliases, and the SQL Server `OUTPUT` clause on INSERT parses in every
  dialect. (#513)
- **`gosqlx.ParseBytes`** passes bytes straight to the tokenizer, and seven
  previously skipped extraction cases (CASE, CAST, IN, BETWEEN, EXTRACT,
  recursive CTEs) are fixed. (#511)

### Security
- **Metrics error counters are bounded**: error statistics were keyed by
  `err.Error()`, an unbounded map that could exhaust memory. They are now
  counted per error code. (#517)
- **Trivy findings**: `golang.org/x/crypto` raised to v0.54.0 and
  `brace-expansion` pinned to `^5.0.8` in the VS Code extension. (#528)

### Internal
- CI: performance-regression and fuzz-regression jobs, `codecov.yml` thresholds,
  and the `bodyclose`/`noctx` linters (#512); a CI gate against new
  `p.dialect ==` comparisons (#518); race tests run through `task test:race`
  with a separate CGO `task test:cbinding` job (#513, #517).
- Website: site revamp, light-mode fixes and animations (#514, #515, #516).
- Docs: version and rule-count sweep (#510); integrations bumped to v1.14.0
  (#509).

## [1.14.0] - 2026-04-12 — Dialect-Aware Transforms, Snowflake 100%, Schema Introspection

Headline themes: dialect-aware transforms, Snowflake at 100% of the QA corpus, ClickHouse significantly expanded (83% of the QA corpus, up from 53%), live schema introspection, SQL transpilation, and first-class integration sub-modules (OpenTelemetry and GORM). Drop-in upgrade from v1.13.0 — no breaking changes.

### Added

#### Dialect-aware formatting (closes #479)
- **`transform.FormatSQLWithDialect(stmt, keywords.SQLDialect)`**: renders an AST using dialect-specific row-limiting syntax — `SELECT TOP n` for SQL Server, `FETCH FIRST n ROWS ONLY` for Oracle, `LIMIT n` for PostgreSQL/MySQL/SQLite/Snowflake/ClickHouse/MariaDB
- **`transform.ParseSQLWithDialect(sql, keywords.SQLDialect)`**: dialect-aware parsing convenience wrapper
- `FormatOptions.Dialect` field threads dialect through the formatter pipeline
- `normalizeSelectForDialect()` converts `Limit`/`Offset` into `TopClause` (SQL Server) or `FetchClause` (Oracle) on a shallow copy — original AST never mutated
- Parsed `TopClause` now renders (previously silently dropped — a long-standing bug)
- SQL Server pagination: `OFFSET m ROWS FETCH NEXT n ROWS ONLY` when both limit and offset are set
- PR #507

#### Snowflake dialect (100% QA corpus — 87/87 queries, epic #483)
- **`MATCH_RECOGNIZE`** clause (SQL:2016 R010): PARTITION BY, ORDER BY, MEASURES, ONE/ALL ROWS PER MATCH, AFTER MATCH SKIP, PATTERN, DEFINE (PR #506)
- **`@stage` references** in FROM clause with optional path and file format (PR #505)
- **`MINUS` as EXCEPT synonym** for Snowflake/Oracle (PR #494); fix for MINUS-as-alias edge case (PR #504)
- **`SAMPLE` / `TABLESAMPLE`** clause with BERNOULLI/ROW/SYSTEM/BLOCK methods (PR #501)
- **`QUALIFY`** clause for window-function filtering (Snowflake/BigQuery) (PR #490)
- **VARIANT colon-path expressions** (`expr:field.sub[0]`) (PR #496)
- **Time-travel** `AT`/`BEFORE`/`CHANGES` on table references (PR #495)
- **`LATERAL FLATTEN`** table function + named arguments (`name => expr`) (PR #492)
- **`TRY_CAST`** + `IGNORE NULLS` / `RESPECT NULLS` for window functions (PR #486)
- **`LIKE ANY`/`LIKE ALL`** and `ILIKE ANY`/`ILIKE ALL` quantifiers (PR #500)
- **`USE [WAREHOUSE|DATABASE|SCHEMA|ROLE]`** and `DESCRIBE` with object-kind prefixes (PR #491)
- **`COPY INTO`**, `PUT`, `GET`, `LIST`, `REMOVE` parse-only stubs (PR #499)
- **`CREATE STAGE`/`STREAM`/`TASK`/`PIPE`/`FILE FORMAT`/`WAREHOUSE`/`DATABASE`/`SCHEMA`/`ROLE`/`SEQUENCE`/`FUNCTION`/`PROCEDURE`** parse-only stubs (PR #498)
- **`CLUSTER BY`**, `COPY GRANTS`, and CTAS (`CREATE TABLE ... AS SELECT`) for CREATE TABLE (PR #504)
- **`ILIKE`** + PIVOT/UNPIVOT support for Snowflake dialect (PR #484)

#### ClickHouse dialect (69/83 QA corpus — 83%, up from 53% in v1.13.0, epic #482)
- Remaining ClickHouse QA gaps (tracked for v1.15): ARRAY JOIN / LEFT ARRAY JOIN, LIMIT n,m BY, named window definitions, scalar CTE subqueries, CREATE MATERIALIZED VIEW / DISTRIBUTED TABLE, SAMPLE with decimal and OFFSET, standalone SELECT ... SETTINGS without preceding FROM/WHERE
- **Reserved-word identifiers**: `table`, `partition`, `tables`, `databases` now valid as column/identifier names (closes #480, PR #481)
- **Nested column types**: `Nullable(T)`, `Array(T)`, `Map(K,V)`, `LowCardinality(T)` in CREATE TABLE (PR #488)
- **Engine clauses**: `MergeTree()`, `ORDER BY`, `PARTITION BY`, `PRIMARY KEY`, `SAMPLE BY`, `TTL`, `SETTINGS` (PR #488)
- **Parametric aggregates**: `quantile(0.95)(duration)` double-paren syntax (PR #487)
- **Bare-bracket array literals**: `[1, 2, 3]` without ARRAY keyword (PR #485)
- **`ORDER BY ... WITH FILL`** with FROM/TO/STEP (PR #493)
- **`CODEC(...)`** column compression option (PR #497)
- **`WITH TOTALS`** in GROUP BY, **`LIMIT ... BY`** clause, **ANY/ALL JOIN** strictness prefix, `DEFAULT` as identifier (PR #503)
- **`SETTINGS`** clause on SELECT and in CREATE TABLE, **`TTL`** column clause, **`INSERT ... FORMAT`** (JSONEachRow, CSV, Parquet, etc.) (PR #489)

#### MariaDB dialect
- New `DialectMariaDB` extending MySQL (`mariadb`) (PR #431)
- **SEQUENCE DDL**: `CREATE/DROP/ALTER SEQUENCE` with full option set (START WITH, INCREMENT BY, MINVALUE/MAXVALUE, CYCLE, CACHE, NOCACHE)
- **Temporal tables**: `FOR SYSTEM_TIME`, `WITH SYSTEM VERSIONING`, `PERIOD FOR`
- **Hierarchical queries**: `CONNECT BY` with `PRIOR`, `START WITH`, `NOCYCLE`
- Added to playground and WASM dialect map (PR #432)

#### SQL Server enhancements
- **PIVOT / UNPIVOT** clause parsing (T-SQL) (PR #477)

#### SQL Transpilation (`pkg/transpiler`)
- **`Transpile(sql, from, to keywords.SQLDialect)`**: composable rewrite-rule pipeline for cross-dialect conversion (PR #449)
  - MySQL → PostgreSQL: `AUTO_INCREMENT` → `SERIAL`/`BIGSERIAL`, `TINYINT(1)` → `BOOLEAN`
  - PostgreSQL → MySQL: `SERIAL` → `INT AUTO_INCREMENT`, `ILIKE` → `LOWER() LIKE LOWER()`
  - PostgreSQL → SQLite: `SERIAL`/`BIGSERIAL` → `INTEGER`, array types → `TEXT`
- **`gosqlx.Transpile()`** top-level convenience wrapper
- **`gosqlx transpile --from <dialect> --to <dialect>`** CLI subcommand

#### Live schema introspection (`pkg/schema/db`)
- **`Loader` interface** with `DatabaseSchema`/`Table`/`Column`/`Index`/`ForeignKey` types (PR #448)
- **PostgreSQL loader** (`pkg/schema/postgres`): introspects tables, columns (with primary/unique flags), indexes, and foreign keys via `information_schema` and `pg_catalog`
- **MySQL loader** (`pkg/schema/mysql`): introspects tables, columns, indexes, and foreign keys via `information_schema`
- **SQLite loader** (`pkg/schema/sqlite`): introspects via PRAGMA commands (pure Go, no cgo)
- **`gosqlx.LoadSchema()`** top-level dialect-agnostic convenience wrapper
- Integration tests using `testcontainers-go` v0.32.0 for PostgreSQL and MySQL loaders

#### DML Transform API (`pkg/transform`)
- `AddSetClause`, `SetClause`, `RemoveSetClause`, `ReplaceSetClause` for UPDATE statements (PR #446)
- `AddReturning`, `RemoveReturning` for INSERT/UPDATE/DELETE (PR #446)

#### Linter — expanded from 10 to 30 rules (PR #445)
- New rule categories: **safety**, **performance**, **naming** (alongside existing style and whitespace)
- Rules cover SQL injection patterns, missing WHERE clauses on UPDATE/DELETE, implicit type conversions, inconsistent identifier casing, table aliasing conventions, and more
- See `docs/LINTING_RULES.md` for full reference

#### Optimization Advisor (`pkg/advisor`)
- 12 new optimization rules: **OPT-009 through OPT-020** (PR #464)
- `gosqlx optimize` CLI subcommand runs the full advisor pipeline

#### Fingerprinting (`pkg/fingerprint`)
- **`Normalize(sql)`** canonicalizes literals (`WHERE id = 123` → `WHERE id = ?`) (PR #463)
- **`Fingerprint(sql)`** returns SHA-256 hash of normalized query for deduplication and query caches
- Integration with advisor and linter for aggregated findings

#### Integrations (sub-modules)
- **`integrations/opentelemetry/`**: `InstrumentedParse()` wraps `gosqlx.Parse()` with OpenTelemetry spans including `db.system`, `db.statement.type`, `db.sql.tables`, `db.sql.columns` attributes (PR #451)
- **`integrations/gorm/`**: GORM plugin that records executed query metadata (tables, columns, statement type) via GoSQLX parsing with GORM SQL normalization (backtick identifiers, `?` placeholders); exposes `Stats()` and `Reset()` APIs (PR #452)
- CI workflow for integration sub-modules (`.github/workflows/integrations.yml`)

#### Parser / AST additions
- **DDL formatter**, **`CONNECT BY`** hierarchical queries, **`SAMPLE`** clause (PR #472)
- **JSON function parsing** improvements (PR #460)
- **`gosqlx stats`** CLI subcommand exposes object pool utilization (PR #459)
- **`gosqlx watch`** CLI subcommand for continuous validation (PR #458)
- **`gosqlx action`** GitHub Actions integration with inline annotations (PR #443)

#### C binding
- Coverage hardened from **18% to 93%** via comprehensive test suite (PR #447)

#### Docs, website, and CI
- "Who's Using GoSQLX" section in README (PR #475)
- OpenSSF Scorecard security analysis workflow (PR #443)
- Sentry → GitHub Issues automation (PR #438)
- Website: mobile responsiveness improvements (PR #441), comprehensive a11y/UX audit (PR #440)
- MariaDB + Snowflake added to playground dialect dropdown (PR #432)

### Changed
- **OpenTelemetry SDK** bumped from v1.42.0 to v1.43.0 to address **CVE-2026-39883** (PR #502)
- Linter rule count exposed in glama.json, docs, and CLI help (10 → 30)
- Docs: SQL compatibility matrix updated to reflect Snowflake and ClickHouse 100% pass rate

### Fixed
- **SQL Server TOP rendering**: parsed `TopClause` values now correctly render in formatted output (PR #507). Round-trippers that parse `SELECT TOP 10 * FROM users` and format again will see `TOP 10` preserved — previously it was silently dropped.
- **Snowflake ILIKE + PIVOT/UNPIVOT** parse-time fix (PR #484)
- **MINUS consumed as select-list alias**: `SELECT 1 MINUS SELECT 2` now correctly treats MINUS as a set operator (PR #494)
- **ClickHouse production playground WASM 404**: committed `gosqlx.wasm` to git, removed auto-commit step blocked by branch protection (PRs #423, #424)
- **Playground React error #310**: `useState`/`useCallback` now above early returns (PR #429)
- Website: Vercel Analytics, Speed Insights, and CSP fixes (PR #433); Sentry hydration mismatch (PRs #434, #437, #439)
- CI: `testcontainers` skip on Windows; `.trivyignore` entries for unfixable transitive CVEs; graceful handling of `glama-sync` on non-GA runners

### Deprecated
Carried over from v1.13.0 (no new deprecations in v1.14.0):
- `parser.Parse([]token.Token)` — use `ParseFromModelTokens` instead
- `ParseFromModelTokensWithPositions` — consolidated into `ParseFromModelTokens`
- `ConversionResult.PositionMapping` — always nil, will be removed in v2

### Security
- **CVE-2026-39883** (HIGH, `go.opentelemetry.io/otel/sdk`): resolved by upgrading to v1.43.0 (PR #502)
- **`.trivyignore`** entries audited and documented — all remaining ignores are transitive test-only (Docker via testcontainers) or npm-only (website build-time dependencies, not shipped in Go binaries)

### Companion releases
- **VS Code extension**: bumped to **1.14.0** — tracks library version, no behavioral changes
- **MCP server**: bumped to **1.14.0** — glama.json updated with MariaDB and ClickHouse in dialect list
- **`pygosqlx` Python bindings**: bumped to **0.2.0** — Python bindings follow an independent semver track (alpha) since they have not yet received the same QA sweep as the core library

## [1.13.0] - 2026-03-20 — ClickHouse Dialect & LSP Semantic Tokens

### Added
- ClickHouse SQL dialect support (`DialectClickHouse = "clickhouse"`) with 30+ keywords
- `PrewhereClause` field on `SelectStatement` AST for ClickHouse PREWHERE optimization
- `Final` field on `TableReference` for ClickHouse MergeTree FINAL modifier
- PREWHERE clause parsing in ClickHouse dialect mode
- FINAL modifier parsing in ClickHouse dialect mode
- GLOBAL IN / GLOBAL NOT IN expression parsing (ClickHouse)
- ClickHouse data types: FixedString, LowCardinality, Nullable, DateTime64, IPv4, IPv6
- MergeTree engine family keywords (MERGETREE, REPLACINGMERGETREE, AGGREGATINGMERGETREE, etc.)
- LSP semantic token provider (`textDocument/semanticTokens/full`) with 6-type legend: keyword, identifier, number, string, operator, comment
- LSP diagnostic debouncing (300ms) — prevents excessive re-parsing on rapid typing
- LSP document cleanup on `textDocument/didClose`
- Glama MCP registry integration with stdio transport support
- Auto-trigger Glama build on GitHub release via CI (`glama-sync.yml`)
- Sentry error monitoring, tracing, and session replay on website

### Changed
- `ParseFromModelTokens` is now the canonical parse entry point (positions always populated)
- Docker base image Go 1.25 → 1.26 to match go.mod requirement
- Next.js 16.1.6 → 16.1.7 (CVE-2026-27979, CVE-2026-27980, CVE-2026-29057)
- Website rebuilt on Next.js 16 App Router with comprehensive a11y, SEO, and performance audit
- Lighthouse Desktop: 100 Performance / 100 Accessibility / 100 SEO (maintained)
- CI: Vercel deployment working-directory bug fixed (doubled path `website/website/`)

### Deprecated
- `parser.Parse([]token.Token)` — use `ParseFromModelTokens` instead
- `ParseFromModelTokensWithPositions` — consolidated into `ParseFromModelTokens`
- `ConversionResult.PositionMapping` — always nil, will be removed in v2

### Fixed
- Production playground WASM 404 (CI working-directory path doubling)
- WASM service worker cache versioning
- Broken `.md` relative links in docs → `/docs/` URL paths
- JSON-LD BreadcrumbList and Article markup on docs pages
- Horizontal overflow at 320–390px viewport
- Keyboard accessibility (tabIndex) on scrollable code blocks

## [1.12.1] - 2026-03-15 — Website Performance & Mobile Optimization

### Improved
- Lighthouse Desktop: 100 Performance, 100 Accessibility, 100 SEO
- Lighthouse Mobile: 94 Performance, 100 Accessibility, 100 SEO
- CLS reduced from 0.382 to 0 (removed stats animation, added image dimensions, font-size-adjust)
- FCP improved from 2.7s to 2.0s on mobile (self-hosted fonts via @fontsource)
- LCP improved from 3.0s to 2.4s on mobile
- Self-hosted fonts eliminate external Google Fonts request
- AnalyzeTab lazy-loaded via React.lazy() (328KB -> 3.4KB initial chunk)
- WebP logo (7KB vs 134KB PNG)
- Non-blocking font loading with preload/swap pattern

### Fixed
- 20 mobile responsiveness fixes (touch targets, overflow, responsive layout)
- Design consistency (unified cards, buttons, code blocks, padding across all pages)
- WCAG contrast (text-slate-500 -> text-slate-400 for readable text)
- Navbar backdrop-blur for visual separation from hero
- OFL-1.1 license added to CI allow-list for fontsource packages

### Changed
- README redesigned from 1,209 to 215 lines with visual feature grid
- Emdashes replaced with hyphens across 122 files

## [1.12.0] - 2026-03-15 — Custom Domain & Remote MCP Server

### Added
- Custom domain `gosqlx.dev` for the product website
- Custom domain `mcp.gosqlx.dev` for the remote MCP server
- Remote MCP server deployed on Render with smart 3-layer rate limiting
- Rate limiter: tiered IP limits, adaptive load scaling, tool-aware cost weighting
- Handler() and Cfg() methods on MCP Server for middleware composition
- Health endpoint at `/health` with version info
- Dockerfile for containerized MCP server deployment
- render.yaml blueprint for Render deployment
- GitHub Actions workflow for MCP server deployment

### Changed
- Website migrated from `ajitpratap0.github.io/GoSQLX/` to `gosqlx.dev`
- MCP server accessible at `mcp.gosqlx.dev` (previously local-only)
- All documentation URLs updated to use custom domains

### Fixed
- Website audit: 19 fixes across performance, security, accessibility, design, QA
- Lazy WASM loading on homepage (static preview, load on interaction)
- SEO: sitemap, robots.txt, structured data, Twitter cards, RSS feed

## [1.11.1] - 2026-03-15 — Website Polish & SEO

### Fixed
- WASM loading race condition and format parsing in playground
- CSP blocking Astro inline scripts (added unsafe-inline to script-src)
- Base path trailing slash for WASM asset loading
- 19 website audit fixes: broken doc links, mobile layout, accessibility, design tokens
- Hero playground output height and AnalyzeTab CSS conflict

### Improved
- Lazy WASM loading: homepage shows static preview, loads WASM only on user interaction
- Download progress bar for WASM in playground
- Typography: IBM Plex Mono headings, Instrument Sans body
- Hero section: gradient glow effects, gradient headline text
- Feature cards: SVG icons replacing emojis, hover glow effects
- Code examples: Go syntax highlighting with colored spans
- SEO: sitemap, robots.txt, JSON-LD structured data, Twitter cards, RSS feed
- Accessibility: ARIA tab roles, keyboard focus styles, semantic landmarks
- Design tokens: consistent color system replacing raw hex values

## [1.11.0] - 2026-03-14 — Product Website with WASM Playground

### Added
- Full product website built with Astro, React, and Tailwind CSS
- Interactive WASM-powered SQL playground with 4 tabs (AST, Format, Lint, Analyze)
- Documentation hub rendering 32+ existing markdown docs with sidebar navigation
- Blog/release notes auto-generated from CHANGELOG.md
- VS Code extension page with install instructions
- Benchmarks page with performance data
- GitHub Actions deployment to GitHub Pages
- gosqlxAnalyze WASM function for security + optimization analysis
- Dialect parameter support for all WASM functions

## [1.10.4] - 2026-03-14 — AST-based LSP Formatting

### Fixed
- LSP formatting now uses the full AST-based formatter instead of basic line indentation

## [1.10.3] - 2026-03-14 — LSP --stdio compatibility

### Fixed
- Accept --stdio flag in gosqlx lsp command (required by vscode-languageclient)
- Allow empty executablePath in config validation (uses bundled binary fallback)

## [1.10.2] - 2026-03-14 — VS Code Extension Fix

### Fixed
- Include node_modules in VSIX package (vscode-languageclient was missing)
- Add VS Code Marketplace badge and installation section to README

## [1.10.1] - 2026-03-13 — VS Code Marketplace Publishing

### ✨ New Features
- **VS Code Extension on Marketplace**: Extension now published with bundled platform-specific binaries
  - 5 platforms: linux-x64, linux-arm64, darwin-x64, darwin-arm64, win32-x64
  - Smart binary resolution: bundled → user setting → PATH fallback
  - Automated CI publishing on every GoSQLX release tag

---

## [1.10.0] - 2026-03-13 — MCP Server

### ✨ New Features
- **MCP Server** (`pkg/mcp/`, `cmd/gosqlx-mcp/`): All GoSQLX SQL capabilities as Model Context Protocol tools over streamable HTTP
  - 7 tools: `validate_sql`, `format_sql`, `parse_sql`, `extract_metadata`, `security_scan`, `lint_sql`, `analyze_sql`
  - Optional bearer token auth via `GOSQLX_MCP_AUTH_TOKEN`
  - `analyze_sql` fans out all 6 tools concurrently via `sync.WaitGroup`
  - Multi-dialect validation: postgresql, mysql, sqlite, sqlserver, oracle, snowflake, generic

### 📝 Documentation
- `docs/MCP_GUIDE.md` — comprehensive MCP server guide
- `README.md` — MCP feature bullet, installation block, docs table entry
- `docs/ARCHITECTURE.md` — MCP in application layer diagram, new MCP Architecture section
- `docs/API_REFERENCE.md` — pkg/mcp package docs
- `docs/CONFIGURATION.md` — MCP env vars reference
- Go version references updated from 1.21+ to 1.23+ (required by mark3labs/mcp-go)

### 🔧 Build
- Go minimum bumped to 1.23.0 (required by `github.com/mark3labs/mcp-go v0.45.0`)
- Taskfile: `mcp`, `mcp:build`, `mcp:test`, `mcp:install` tasks added

---

## [1.9.3] - 2026-03-08 — License Detection Fix

### 🐛 Bug Fixes
- Replace LICENSE files with exact official Apache 2.0 text for pkg.go.dev detection (PR #356)
- Fix cobra command version string consistency (PR #354)
- Fix remaining 1.9.0 version references in doc comments (PR #355)

### 📝 Note
v1.9.2 was cached by the Go module proxy before the LICENSE fix landed,
so pkg.go.dev could not detect the license. This release ensures the
corrected LICENSE is served for `go get` users.

---

## [1.9.2] - 2026-03-08 — Documentation, Community Health & License Fixes

### 📚 Documentation (PR #351)
- Fix pkg.go.dev license detection (Apache-2.0 now properly detected)
- Comprehensive doc improvements across the project

### 🌍 Community (PR #350)
- Open-source health files (CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, etc.)
- LLM discovery metadata (llms.txt, llms-full.txt)
- SEO improvements for project discoverability

### 🐛 Bug Fixes (PR #352)
- Fix leading blank line in vscode-extension/LICENSE

---

## [1.9.1] - 2026-02-28 — Documentation & Community Health

Documentation and community-health release; no runtime behavior changes.
(These changes were also announced in the 1.9.2 notes.)

### 📚 Documentation (PR #351)
- Fix pkg.go.dev license detection and add comprehensive doc comments across
  `pkg/sql/ast`, `pkg/transform`, `pkg/sql/parser`, `pkg/errors`, `pkg/models`,
  `pkg/formatter`, `pkg/gosqlx` and the tokenizer packages

### 🌍 Community (PR #350)
- Open-source health files (issue and discussion templates, SUPPORT.md, etc.)
- LLM discovery metadata and SEO improvements for project discoverability

---

## [1.9.0] - 2026-02-28 - SQLite PRAGMA, Tautology Detection & 19 Post-UAT Fixes

19 actionable bugs fixed (PR #348) — 3 new capabilities, 8 parser fixes,
5 CLI output bugs, 3 CLI UX improvements, 2 security scanner improvements.

### Highlights
- SQLite PRAGMA statement fully implemented (bare, arg, and assignment forms)
- WITHOUT ROWID support in CREATE TABLE
- Tautology injection detection (1=1, 'a'='a', OR TRUE) → CRITICAL
- UNION false-positive eliminated: generic UNION is now HIGH, not CRITICAL
- lint command usable as CI gate (exits 1 on any violation)
- token_count, Query Size, CTE output, and SELECT indentation all fixed

### ✨ Features
[DIALECT-3] SQLite PRAGMA parsing — PragmaStatement AST node + pragma.go parser
[DIALECT-4] SQLite WITHOUT ROWID on CREATE TABLE; reserved keywords as DDL column names
[SEC-1]     Tautology detection in ScanSQL(): numeric/string/identifier/OR TRUE patterns

### 🐛 Bug Fixes
[ERR-1]     E1009 ErrCodeUnterminatedBlockComment replaces generic E1002 for /* ... */
[DIALECT-1] MySQL backtick-quoted reserved words now parsed as identifiers
[DIALECT-2] SQL Server bracket-quoted reserved words now parsed as identifiers
[CORE-1]    KEY/INDEX/VIEW reserved keywords now valid in qualified identifiers (a.key)
[CORE-2]    NATURAL JOIN stores type "NATURAL" not "NATURAL INNER"
[CORE-3]    OVER <window_name> (bare name, no parens) now supported per SQL:2003 §7.11
[CLI-1/2]   token_count uses actual tokenizer output count
[CLI-3]     analyze Query Size shows real character and line counts
[CLI-4]     format first SELECT column is now correctly indented
[CLI-5]     parse output includes has_with/cte_count for CTE queries
[CLI-6]     validate no longer prints usage block on domain errors
[CLI-7]     lint exits 1 when any violation found (usable as CI gate)
[CLI-8]     validate output standardized to ✅/❌

### 🔒 Security
[SEC-2]     UNION detection split: PatternUnionInjection (CRITICAL, system tables +
            NULL padding) and PatternUnionGeneric (HIGH, generic UNION SELECT)
            — eliminates false-positive CRITICAL on legitimate application queries

---

## [1.8.0] - 2026-02-24 - Multi-Dialect Engine, Query Transform API, WASM Playground & Token Type Overhaul

This release represents the largest update since v1.0.0 with **74 commits** across 30+ PRs. It introduces a dialect-aware parsing engine with full MySQL syntax support, a programmatic Query Transform API, WebAssembly browser playground, comment-preserving formatter, AST-to-SQL serialization, and completes a multi-phase token type refactor that delivers ~50% faster parsing.

### Highlights
- **Dialect Mode Engine**: Thread SQL dialect through tokenizer and parser with `ParseWithDialect()` / `--dialect` CLI flag
- **MySQL Syntax Support**: SHOW, DESCRIBE, REPLACE INTO, ON DUPLICATE KEY UPDATE, LIMIT offset/count, GROUP_CONCAT with SEPARATOR, MATCH AGAINST, REGEXP/RLIKE
- **Query Transform API**: Programmatic SQL rewriting — add WHERE clauses, columns, JOINs, pagination, rename tables via composable rules
- **WASM Playground**: Browser-based SQL parsing, formatting, linting, and validation via WebAssembly
- **Comment Preservation**: SQL comments survive parse-format round-trips
- **AST-to-SQL Serialization**: `SQL()` methods on all AST nodes enable full roundtrip support
- **Token Type Overhaul (BREAKING)**: Legacy string-based `token.Type` removed; all token comparisons now use O(1) integer operations (~50% faster parsing)
- **AST-based Formatter**: Configurable SQL formatter with CompactStyle/ReadableStyle presets and keyword casing options
- **DDL Formatters**: Format() methods for ALTER TABLE, CREATE INDEX/VIEW, DROP, TRUNCATE and more
- **Error Recovery**: Multi-error parsing with `ParseWithRecovery()` for IDE-quality diagnostics
- **Dollar-Quoted Strings**: PostgreSQL `$$body$$` and `$tag$body$tag$` tokenizer support
- **~50% Faster Parsing**: Token type unification eliminates string comparisons on all hot paths

---

### ✨ Features

#### Dialect Mode Engine (PR #315, closes #249 Phase 1)
- `tokenizer.NewWithDialect(dialect)` constructor for dialect-aware keyword recognition
- `tokenizer.SetDialect(dialect)` to reconfigure pooled tokenizers
- `parser.WithDialect(dialect)` parser option
- `parser.ParseWithDialect(sql, dialect)` / `ValidateWithDialect(sql, dialect)` convenience functions
- `ParseBytesWithDialect` / `ValidateBytesWithDialect` byte-slice variants
- CLI `--dialect` flag for `validate` and other commands
- Defaults to PostgreSQL for backward compatibility

#### MySQL Syntax Support (PR #316, closes #249 Phase 2)
- **LIMIT offset, count**: MySQL-style `LIMIT 10, 20` (offset first, then count)
- **ON DUPLICATE KEY UPDATE**: MySQL upsert syntax for INSERT statements
- **SHOW statements**: `SHOW TABLES`, `SHOW DATABASES`, `SHOW CREATE TABLE x`
- **DESCRIBE/EXPLAIN**: Table description commands
- **REPLACE INTO**: MySQL-specific insert-or-replace statement
- **UPDATE/DELETE with LIMIT**: MySQL extension for limiting affected rows
- **INTERVAL number unit**: MySQL-style `INTERVAL 30 DAY` (in addition to PostgreSQL's `INTERVAL '30 days'`)
- **IF()/REPLACE() functions**: Keywords usable as function names in MySQL mode
- **GROUP_CONCAT**: With ORDER BY and SEPARATOR clause support
- **MATCH AGAINST**: Full-text search expressions
- **REGEXP/RLIKE**: Regular expression operators
- New AST nodes: `ShowStatement`, `DescribeStatement`, `ReplaceStatement`
- New token types: `TokenTypeShow`, `TokenTypeDescribe`, `TokenTypeExplain`
- 30 MySQL test data files, 15+ unit tests

#### Query Rewriting/Transform API (PR #285, closes #247)
- New `pkg/transform/` package for programmatic SQL modification via AST manipulation
- **WHERE**: `AddWhere`, `RemoveWhere`, `ReplaceWhere`, `AddWhereFromSQL`
- **Columns**: `AddColumn`, `RemoveColumn`, `ReplaceColumn`, `AddSelectStar`
- **JOINs**: `AddJoin`, `RemoveJoin`, `AddJoinFromSQL`
- **Tables**: `ReplaceTable`, `AddTableAlias`, `QualifyColumns`
- **LIMIT/OFFSET**: `SetLimit`, `SetOffset`, `RemoveLimit`, `RemoveOffset`
- **ORDER BY**: `AddOrderBy`, `RemoveOrderBy`
- `Rule` interface with `Apply(stmt)` and `RuleFunc` adapter for composable rule chaining
- 5 documented examples: multi-tenant filtering, column projection, JOIN injection, pagination, table migration
- 28 tests across 6 test files

#### Comment Preservation in AST and Formatter (PR #311, closes #275)
- `models.Comment` type for representing SQL comments with position information
- Tokenizer captures line (`--`) and block (`/* */`) comments during tokenization
- AST stores captured comments and emits them during formatting
- Formatter preserves comments through parse-format round-trips
- AST pool properly resets comments on release

#### WASM Build + Web Playground (PR #309, closes #226)
- WebAssembly build target for browser-based SQL parsing
- WASM bindings for parse, format, lint, and validate operations
- Single-page playground with split-pane UI
- Ready for GitHub Pages deployment

#### AST-to-SQL Serialization with Roundtrip Support (PR #234, closes #221)
- `SQL()` methods on all AST node types: SELECT, INSERT, UPDATE, DELETE, CREATE TABLE/INDEX/VIEW, ALTER TABLE, DROP, TRUNCATE, MERGE, CTEs, set operations
- Expression serialization: Binary, Unary, CASE, CAST, BETWEEN, IN, EXISTS, IS NULL, LIKE, subqueries, function calls, EXTRACT, POSITION, SUBSTRING, INTERVAL
- Clause serialization: WHERE, JOIN, ORDER BY, GROUP BY, HAVING, LIMIT, OFFSET, FETCH, FOR UPDATE, window functions, DISTINCT ON, LATERAL, RETURNING, ON CONFLICT
- 29 roundtrip tests verifying `parse(sql).SQL()` → parse again → idempotent

#### AST-based SQL Formatter with Style Presets (PR #265, closes #244)
- `FormatOptions` struct with configurable indent style (spaces/tabs), indent width, keyword case (upper/lower/preserve), line width
- **CompactStyle**: Minimal whitespace, single-line output, preserved keyword case
- **ReadableStyle**: Indented, keywords uppercase, one clause per line, semicolons
- `gosqlx.Format()` updated to use AST-based formatting
- 12 tests covering both styles, keyword casing, roundtrip verification, all major statement types

#### DDL Statement Formatters (PR #284, closes #271)
- `Format()` methods for: AlterTableStatement (ADD/DROP COLUMN, constraints, multi-action), CreateIndexStatement (UNIQUE, IF NOT EXISTS, USING, WHERE), CreateViewStatement (OR REPLACE, TEMPORARY), CreateMaterializedViewStatement (TABLESPACE, WITH DATA), RefreshMaterializedViewStatement (CONCURRENTLY), DropStatement (IF EXISTS, CASCADE/RESTRICT), TruncateStatement (RESTART/CONTINUE IDENTITY)
- 23 new tests covering compact and readable styles

#### Error Recovery for Multi-Error Parsing (PR #236, closes #218)
- Parser error recovery: synchronizes to next statement on error and continues parsing
- Returns partial AST with all collected errors for IDE-quality diagnostics

#### ParseWithRecovery API + LSP Integration (PR #264, closes #245)
- `gosqlx.ParseWithRecovery()` high-level API returning partial AST and all errors
- LSP `validateDocument` upgraded to use `ParseWithRecovery` for multi-error diagnostics
- 8 new LSP functional tests covering diagnostics, completion, and hover

#### Dollar-Quoted String Support (PR #233, closes #217)
- PostgreSQL `$$body$$` and `$tag$body$tag$` syntax in tokenizer
- Handles empty tags, named tags, nesting, multiline, unterminated errors
- Security scanner strips dollar-quoted content to prevent bypass and false positives
- 13 tokenizer + 5 security tests

#### Schema-Aware Validation Package (PR #209, closes #82)
- `pkg/schema/` with constraint validation: NOT NULL checking for INSERT/UPDATE
- Type compatibility checking for INSERT values vs column types
- Foreign key integrity validation
- Object pooling for validation maps; case-insensitive table/column lookups

#### Query Optimization Engine (PR #210, closes #81)
- `pkg/advisor/` (renamed from `pkg/optimizer/` in PR #261) with 12 optimization rules
- Rules OPT-001 through OPT-012: SELECT * detection, missing WHERE, Cartesian products, DISTINCT overuse, subquery in WHERE, OR in WHERE, leading wildcard LIKE, function on indexed column, N+1 query detection, index recommendations, join order optimization, query cost estimation
- CLI command `gosqlx optimize` with text/JSON output
- Complexity scoring and query classification

#### Snowflake Dialect Support (PR #211)
- Snowflake dialect keyword detection and support
- Multi-dialect detection engine with weighted scoring
- Dialect-specific keyword sets for Snowflake, PostgreSQL, MySQL, SQL Server, Oracle, SQLite

#### Python Bindings Foundation (PR #208, closes #75)
- CGo shared library (`pkg/cbinding/`) for FFI integration
- Python package `pygosqlx` with parse, validate, format, extract_tables APIs
- Thread-safe and memory-safe via ctypes FFI

#### GitHub Action for SQL Lint + Validation (PRs #237, #259, closes #223, #242)
- GitHub Action published to marketplace as **GoSQLX Lint Action**
- Inputs: `sql-files`, `rules`, `severity`, `config`, `timeout`
- PR annotations (`::error`, `::warning`), SARIF output support
- Rewritten in Go as `gosqlx action` subcommand (PR #310, closes #251) for better error handling

#### Public Formatter Package (PR #307)
- `pkg/formatter/` with clean public API: `formatter.New(opts).Format(sql)` and `formatter.FormatString(sql)`

#### VSCode Extension + Editor LSP Docs (PR #263, closes #246)
- Updated VSCode extension for marketplace publishing
- Added Neovim and JetBrains LSP configuration documentation

#### Replace DebugLogger with slog (PR #262, closes #224)
- Custom `DebugLogger` interface replaced with Go standard `log/slog` (Go 1.21+)
- `SetLogger(*slog.Logger)` method replaces `SetDebugLogger`
- Structured debug logging guarded by level checks (zero cost when disabled)

---

### 🐛 Bug Fixes

#### Batch 1 — Critical Bug Fixes (PR #304, closes #288, #289, #291)
- **INSERT ... SELECT**: Parser now accepts `INSERT INTO ... SELECT` in addition to `INSERT INTO ... VALUES` with UNION support
- **Non-zero exit codes**: `format` and `lint` CLI commands now return non-zero exit codes on failure
- **SetLimit validation**: Added test coverage for negative values and zero

#### Batch 2 — UX/Consistency Fixes (PR #305, closes #290, #292, #294, #295)
- **Consistent inline SQL handling** for format/validate/lint commands
- **RemoveColumn** now returns error for missing columns instead of silent no-op
- **TTY detection**: CLI shows help instead of hanging when no input is piped
- **Trailing newline** added to format output
- Narrowed `InsertStatement.Query` to `QueryExpression` interface
- Named `Formatter` interface replaces ad-hoc type assertions

#### Batch 3 — Parser Strictness (PR #306, closes #296, #300)
- `SELECT FROM users` (missing column list) now returns error
- `SELECT * FROM users WHERE` (incomplete WHERE) now returns error
- `SELECT * FROM` (missing table name) now returns error
- `SELECT * FROM t1, t2` comma-separated tables now parse correctly
- `WithStrictMode()` parser option that rejects empty statements between semicolons

#### Batch 4 — Enhancements (PR #307, closes #273, #293, #297, #298, #299)
- **validate --check** quiet mode: `--check` alias for `--quiet`, only exit code produced
- **Wide SELECT proven O(n)**: Benchmark confirmed linear scaling (100→5000 columns)
- Pre-allocated columns/groupBy slices to reduce allocations
- Benchmark CI job fix: added `-run=^$` to skip regular tests, `-timeout=5m` safety net
- Additional UPSERT edge case test coverage

#### Architect Review Quick Wins (PR #312)
- Fixed `lintFile` ignoring `--rules` flag (functional bug)
- Added WASM build verification to CI
- Expanded golangci-lint config with misspell, gocritic checks

#### Other Fixes
- Fixed flaky `TestParseContext_Timeout` on Windows (PR #266)
- Consolidated `UpdateStatement` dual fields (PR #229, closes #216)
- Updated schema package to use `Assignments` instead of removed `Updates` field (PR #240)
- Removed legacy build tags for govet CI fix (PR #239)

---

### ⚡ Performance

#### ~50% Faster Parsing via Token Type Unification (PRs #252, #254, #255, #257, #258, #281, #267, #282, #283)
- All token type checks now use O(1) integer comparison instead of string comparison
- `matchToken()` migrated to O(1) `matchType()` across all 59 call sites
- Benchmark results on Apple M4:
  - SimpleSelect 10 cols: 1542 → 783 ns/op (**49% faster**)
  - SimpleSelect 100 cols: 9736 → 4843 ns/op (**50% faster**)
  - SimpleSelect 1000 cols: 83612 → 39487 ns/op (**53% faster**)
  - SingleJoin: 1425 → 621 ns/op (**56% faster**)
  - SimpleWhere: 736 → 373 ns/op (**49% faster**)

#### Validate() Fast Path (PR #308, closes #274)
- Skip full AST construction for validation-only calls

#### ParseBytes Zero-Copy (PR #308, closes #277)
- Avoid `string([]byte)` allocation in `ParseBytes`

#### Pool TokenConverter (PR #278, closes #269)
- Eliminate per-call map allocation via sync.Pool

#### Reduced Parser Test Runtime (PR #287, closes #273)
- Faster test suite execution

#### Full Pipeline Benchmark (PR #231, closes #222)
- `BenchmarkFullPipeline` covering tokenize→convert→parse for 10 query types
- `BenchmarkParseError` benchmarking error handling paths

---

### 🔧 Refactoring

#### Token Type Unification — Complete (#215, PRs #252, #254, #255, #257, #258, #281, #267, #282, #283)
- **Phase 1** (PR #252): `TokenType.String()` switch-based implementation, `ParseFromModelTokens()` entry point
- **Phase 2A** (PR #254): Core parser token infrastructure migration
- **Phase 2B** (PR #255): Remaining parser files migration
- **Phase 2C** (PR #257): Test files migration to `models.TokenType`
- **Phase 3A** (PR #258): `matchToken()` and remaining string Type usage migrated
- **Phase 3B** (PRs #281, #267): `ConvertTokensForParser` eliminated, `token_converter.go` deleted (~1,100 net lines removed)
- **Phase 4A** (PR #282): `matchToken()` to O(1) int comparison (~50% faster)
- **Phase 4B** (PR #283): **BREAKING** — Legacy `token.Type` string system removed, `ModelType` renamed to `Type`, net -1,680 lines

#### Split cmd/ Package into Sub-Packages (PR #314)
- Extracted `cmd/gosqlx/internal/lspcmd/`, `actioncmd/`, `optimizecmd/`, `cmdutil/`
- Each sub-package exports `NewCmd()` returning `*cobra.Command`
- Pure structural refactor, no behavior changes

#### Rename pkg/optimizer → pkg/advisor (PR #261, closes #243)
- Better reflects static analysis nature (pattern-matching rules, not query optimization)

#### Replace DebugLogger with slog (PR #262, closes #224)
- Replaces custom interface with Go standard `log/slog`

#### Resolve Remaining TODOs (PR #260, closes #248)
- Cleaned up tracked TODO items across the codebase

---

### 🔒 Security

#### Enhanced Security Scanner (PR #308, closes #276)
- LIKE injection detection patterns
- Blind injection detection (time-based, boolean-based)
- Enhanced tautology detection
- Rule registry architecture for extensible pattern matching
- Dollar-quoted string stripping prevents bypass and false positives (PR #233)

---

### 📦 CI/CD

- Consolidated CI workflows and updated action versions (PR #286)
- Re-enabled errcheck, govet, staticcheck linters (PR #235, closes #219)
- Lowered Go version requirement to 1.21+ (PR #228, closes #213)
- Added dedicated `-race` test CI job (PR #313)
- Added WASM build verification to CI (PR #312)
- Expanded golangci-lint config with misspell, gocritic (PR #312)
- GitHub Action rewritten in Go for reliability (PR #310, closes #251)

---

### 📚 Documentation

- Fixed README accuracy issues and updated for v1.7.0 (PR #207)
- Added VSCode extension and editor LSP setup documentation (PR #263)
- 5 documented transform API examples in `examples/transform/`
- Added `ACTION_README.md` for GitHub Action usage

---

### ⚠️ Breaking Changes

#### Token Type System Overhaul (PR #283, closes #215)

The legacy string-based `token.Type` system has been removed entirely. This is a breaking change for code that directly references the old string-based token types.

```go
// Before (v1.7.0 — string-based):
tok := token.Token{Type: token.SELECT, ModelType: models.TokenTypeSelect, Literal: "SELECT"}
if tok.Type == token.SELECT { ... }

// After (v1.8.0 — int-based):
tok := token.Token{Type: models.TokenTypeSelect, Literal: "SELECT"}
if tok.Type == models.TokenTypeSelect { ... }
```

**What changed:**
- Removed `type Type string` from `pkg/sql/token`
- Removed `Type` (string) field from `token.Token` struct
- Renamed `ModelType` field to `Type` in `token.Token` (now `models.TokenType` int)
- Removed all string-based token constants (`token.SELECT`, `token.FROM`, etc.)
- Removed `stringTypeToModelType` bridge map and `normalizeTokens()`

**Who is affected:** Only users who directly access `token.Token` fields or use string-based token constants from `pkg/sql/token`. Users of the high-level `gosqlx.Parse()` / `gosqlx.Validate()` API are **not affected**.

See [Migration Guide](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/MIGRATION.md) for detailed migration instructions.

---

### 🧪 Testing

- Fuzz testing for parser, security scanner, and formatter (PR #279, closes #270)
- AST and models test coverage boost (PR #280, closes #268)
- Negative parser test suite with pool contamination tests (PR #232, closes #220)
- Real-world SQL test corpus: TPC-H, TPC-DS, ORM patterns (PR #238, closes #225)
- Parser fuzz tests (PR #230, closes #214)
- Parser coverage improved from 79.8% to 84.7% (PR #206)
- gosqlx package coverage improved from 71.6% to 84.0% (PR #313)
- Added comprehensive MySQL test suite with 30 test data files (PR #316)

---

### 🔄 License

- Relicensed from AGPL to **Apache License 2.0** (PR #227, closes #212)

---

## [1.7.0] - 2026-02-12 - Parser Enhancements: Schema-Qualified Names, Array/Regex Operators & SQL Standards

This release delivers 9 commits with major parser enhancements across 4 feature batches, 2 critical bug fixes, and comprehensive test improvements. Schema-qualified table names (`schema.table`) now work across all statement types, and the parser gains support for ARRAY constructors, regex operators, INTERVAL expressions, FETCH/FOR UPDATE, multi-row INSERT, PostgreSQL UPSERT, type casting, and positional parameters.

### Highlights
- **Schema-Qualified Names**: `schema.table` and `db.schema.table` support in SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, TRUNCATE, JOIN (Fixes #202)
- **Double-Quoted Identifiers**: ANSI SQL quoted identifiers in all DML/DDL statements (#200, #201)
- **Parser Batches 5-8**: ARRAY constructors, WITHIN GROUP, JSONB operators, INTERVAL, FETCH, FOR UPDATE, multi-row INSERT, UPSERT, type casting (`::` operator), positional parameters (`$1`), array subscript/slice, regex operators, BETWEEN tests
- **Test Coverage**: 30+ new test cases for schema qualification, tuple IN expressions, quoted identifiers

---

### Added - Parser Enhancements Batch 5 (PR #187)

#### ARRAY Constructor Syntax (#182)
- `ARRAY[1, 2, 3]` constructor expression parsing
- Nested arrays: `ARRAY[ARRAY[1,2], ARRAY[3,4]]`
- Empty arrays: `ARRAY[]`

#### WITHIN GROUP Ordered-Set Aggregates (#183)
- `PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY salary)` syntax
- Supports PERCENTILE_DISC, MODE, and other ordered-set aggregates
- Added `WithinGroup` field to `FunctionCall` AST

#### JSONB Operators Enhancement
- Concatenation operator: `||` for JSONB
- Delete operators: `-` (key delete), `#-` (path delete)
- All 10 JSON/JSONB operators fully supported

---

### Added - Parser Enhancements Batch 6 (PR #196)

#### PostgreSQL UPSERT / ON CONFLICT (#193)
- `INSERT ... ON CONFLICT (columns) DO NOTHING` syntax
- `INSERT ... ON CONFLICT (columns) DO UPDATE SET ...` syntax
- `ON CONFLICT ON CONSTRAINT constraint_name` variant
- Added `OnConflict` AST node with target columns, constraint, and update actions

#### PostgreSQL Type Casting (#188)
- `expr::type` operator syntax (e.g., `'123'::INTEGER`, `column::TEXT`)
- Chained casts: `value::TEXT::VARCHAR(50)`
- Parameterized types: `name::VARCHAR(100)`
- Array types: `tags::TEXT[]`
- All standard data types supported

#### Positional Parameters (#195)
- `$1`, `$2`, `$N` parameter placeholders
- Works in all expression contexts (WHERE, SELECT, VALUES, etc.)

---

### Added - Parser Enhancements Batch 7 (PR #197)

#### INTERVAL Expressions
- `INTERVAL '1 year'`, `INTERVAL '30 days'` syntax
- Time intervals: `INTERVAL '2 hours 30 minutes'`
- Added `IntervalExpression` AST node

#### FETCH FIRST/NEXT Enhancements
- Extended FETCH clause with additional syntax variants
- Better SQL-99 compliance for OFFSET-FETCH patterns

#### FOR UPDATE / FOR SHARE (SQL:2003)
- `SELECT ... FOR UPDATE` row-level locking
- `SELECT ... FOR SHARE` shared locking
- `FOR UPDATE OF table_name` targeted locking
- `FOR UPDATE NOWAIT` / `FOR UPDATE SKIP LOCKED`
- Added `ForClause` AST node

#### Multi-row INSERT (#179)
- `INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')` syntax
- Updated `InsertStatement.Values` to `[][]Expression` for multi-row support

---

### Added - Parser Enhancements Batch 8 (PR #198)

#### Array Subscript and Slice (#180, #190)
- `array[1]` subscript access
- `array[1:3]` slice syntax
- Chained access: `matrix[1][2]`
- Added `ArraySubscriptExpression` AST node

#### Regex Operators (#191)
- `~` case-sensitive match
- `~*` case-insensitive match
- `!~` case-sensitive not match
- `!~*` case-insensitive not match

#### BETWEEN Expression Tests
- Comprehensive test suite for BETWEEN with complex expression bounds

---

### Fixed

#### Schema-Qualified Table Names (#202, PR #204)
- `SELECT * FROM schema.table_name` now parses correctly (was: E2002 error)
- Added `parseQualifiedName()` helper supporting up to 3-part names (`db.schema.table`)
- Applied to: SELECT FROM, JOIN, INSERT INTO, UPDATE, DELETE FROM, CREATE TABLE/VIEW/INDEX, DROP, TRUNCATE, REFRESH MATERIALIZED VIEW
- Removed "Schema-Qualified Table Names" from known parser limitations
- Enabled `TestExtractTablesQualified_WithSchema` with 6 test cases
- 24 new parser tests in `schema_qualified_test.go`

#### Double-Quoted Identifiers in DML/DDL (#200, PR #201)
- `isIdentifier()` now used instead of `isType(TokenTypeIdentifier)` across all parsers
- Fixed in: INSERT, UPDATE, DELETE, MERGE, CREATE, DROP, TRUNCATE, REFRESH, CTE, constraints
- 527 lines of new tests in `double_quoted_identifier_test.go`

---

### Improved

#### Documentation (PRs #185, #186)
- Comprehensive godoc documentation update across all packages
- Updated docs to reflect v1.6.0 features as available

#### Test Coverage
- Tuple expressions in IN clause: comprehensive tests (PR #199)
- Safe type assertions pattern applied across test files
- Performance regression test baselines updated for CI variability

---

### Known Issues (Resolved from v1.6.0)

The following issues from v1.6.0 Known Issues have been resolved:
- ~~**#179**: Multi-row INSERT VALUES syntax~~ → Fixed in PR #197
- ~~**#180**: BETWEEN with complex expression bounds~~ → Fixed in PR #198
- ~~**#181**: Tuple expressions in IN clause~~ → Tests added in PR #199
- ~~**#182**: PostgreSQL ARRAY constructor syntax~~ → Fixed in PR #187
- ~~**#183**: WITHIN GROUP ordered set aggregates~~ → Fixed in PR #187

### Remaining Known Issues
- **#178**: PostgreSQL JSONB existence operators (?, ?|, ?&) in parser (partial - tokenizer supports them)
- Oracle PL/SQL `CREATE OR REPLACE FUNCTION` not supported (part of #202 report)

## [1.6.0] - 2025-12-09 - Major Feature Release: PostgreSQL Extensions, LSP Server & Developer Tools

This release represents a major milestone with 20+ PRs merged, adding comprehensive PostgreSQL support, a full Language Server Protocol implementation, VSCode extension, and significant performance optimizations.

### Highlights
- **PostgreSQL Extensions**: LATERAL JOIN, JSON/JSONB operators, DISTINCT ON, FILTER clause, aggregate ORDER BY
- **Language Server Protocol**: Full LSP server for IDE integration with real-time diagnostics
- **VSCode Extension**: Official extension with syntax highlighting, formatting, and autocomplete
- **Performance**: 14x faster token type checking, 575x faster keyword suggestions with caching
- **Developer Experience**: go-task build system, 10 linter rules, structured error codes

---

### Added - PostgreSQL Features (PRs #173-#177)

#### LATERAL JOIN Support (#173)
- Added `Lateral bool` field to `TableReference` AST node
- Parser recognizes LATERAL in FROM and JOIN clauses
- Supports: `LEFT JOIN LATERAL`, `INNER JOIN LATERAL`, `CROSS JOIN LATERAL`
- CLI formatter properly outputs LATERAL keyword

#### ORDER BY inside Aggregates (#174)
- Added `OrderBy []OrderByExpression` field to `FunctionCall` AST
- Supports: STRING_AGG, ARRAY_AGG, JSON_AGG, JSONB_AGG, XMLAGG, GROUP_CONCAT
- Full modifier support: ASC/DESC, NULLS FIRST/LAST
- Works with window functions and complex expressions

#### JSON/JSONB Operators (#175)
- Arrow operators: `->`, `->>` (field access)
- Path operators: `#>`, `#>>` (path access)
- Containment: `@>`, `<@` (contains/contained by)
- Existence: `?`, `?|`, `?&` (key existence checks)
- Delete: `#-` (delete at path)
- Proper operator precedence in expression parsing
- Supports chained operators: `data -> 'a' -> 'b' ->> 'c'`

#### PostgreSQL DISTINCT ON (#171, PR #176)
- `SELECT DISTINCT ON (column1, column2) ...` syntax
- Multi-column expression support
- 8 comprehensive test cases

#### FILTER Clause (SQL:2003 T612, PR #176)
- `COUNT(*) FILTER (WHERE condition)` syntax
- Works with all aggregate functions
- 13 test cases covering edge cases

#### RETURNING Clause (#159, PR #164)
- PostgreSQL-style RETURNING for INSERT, UPDATE, DELETE
- Supports: column names, `*`, qualified names, expressions
- Added `TokenTypeReturning` (379) for RETURNING keyword

---

### Added - Language Server Protocol (PRs #128-#129)

#### LSP Server Implementation (CLI-009)
- JSON-RPC 2.0 protocol handler over stdio
- `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didClose` - Document sync
- `textDocument/publishDiagnostics` - Real-time SQL syntax error reporting
- `textDocument/hover` - Keyword/function documentation (60+ keywords)
- `textDocument/completion` - SQL autocomplete (100+ keywords, 22 snippets)
- `textDocument/formatting` - SQL code formatting
- `textDocument/documentSymbol` - SQL statement outline navigation
- `textDocument/signatureHelp` - Function signatures (20+ SQL functions)
- `textDocument/codeAction` - Quick fixes (add semicolon, uppercase keywords)
- Rate limiting (100 req/sec), content size limits (10MB), document limits (5MB)
- Incremental document sync for better performance with large files
- Error position extraction from parser messages

#### Usage
```bash
gosqlx lsp              # Start LSP server on stdio
gosqlx lsp --log /tmp/lsp.log  # With debug logging
```

---

### Added - VSCode Extension (PRs #132, #135)

#### Official GoSQLX Extension
- Real-time SQL validation via LSP
- SQL syntax highlighting with comprehensive TextMate grammar
- SQL formatting with customizable options
- Intelligent autocomplete for SQL keywords and functions
- Hover documentation for SQL keywords
- Multi-dialect support (PostgreSQL, MySQL, SQL Server, Oracle, SQLite)

#### Commands
- GoSQLX: Validate SQL
- GoSQLX: Format SQL
- GoSQLX: Analyze SQL
- GoSQLX: Restart Language Server

#### Settings
- `gosqlx.enable`: Enable/disable language server
- `gosqlx.executablePath`: Path to gosqlx binary
- `gosqlx.format.indentSize`: Formatting indent size
- `gosqlx.format.uppercaseKeywords`: Uppercase SQL keywords
- `gosqlx.dialect`: SQL dialect selection

---

### Added - SQL Standards Compliance (PRs #124-#126)

#### Token Type Unification (ARCH-002, PR #124)
- **120+ new SQL token types** with proper categorization
- Helper methods: `IsKeyword()`, `IsOperator()`, `IsLiteral()`, `IsDMLKeyword()`, `IsDDLKeyword()`, `IsJoinKeyword()`, `IsWindowKeyword()`, `IsAggregateFunction()`, `IsDataType()`, `IsConstraint()`, `IsSetOperation()`
- ModelType field for O(1) int-based comparisons
- **14x faster** token type checking (0.28ns vs 4.9ns)
- Token range constants for category boundaries

#### FETCH FIRST / OFFSET-FETCH (SQL-99 F861, F862, PR #125)
- `FETCH FIRST n ROWS ONLY` / `FETCH NEXT n ROWS ONLY`
- `FETCH FIRST n ROWS WITH TIES` (preserves ties in sort order)
- `FETCH FIRST n PERCENT ROWS ONLY` (percentage-based limiting)
- `OFFSET n ROWS` combined with FETCH clause
- Added `FetchClause` AST node

#### TRUNCATE TABLE (SQL:2008, PR #126)
- Basic syntax: `TRUNCATE [TABLE] table_name`
- Multiple tables: `TRUNCATE TABLE t1, t2, t3`
- Identity behavior: `RESTART IDENTITY` / `CONTINUE IDENTITY`
- Cascade behavior: `CASCADE` / `RESTRICT`
- Added `TruncateStatement` AST node

#### MATERIALIZED CTE Support (PR #129)
- `WITH cte AS MATERIALIZED (...)` syntax
- `WITH cte AS NOT MATERIALIZED (...)` syntax
- PostgreSQL-compatible optimization hints

---

### Added - Parser Enhancements (PRs #162-#164, #176)

#### Column Constraints (PR #163, #146)
- Column constraints: PRIMARY KEY, NOT NULL, NULL, UNIQUE, DEFAULT, CHECK, REFERENCES, AUTO_INCREMENT
- Table-level constraints: PRIMARY KEY, FOREIGN KEY, UNIQUE, CHECK with CONSTRAINT name
- Parameterized types: VARCHAR(100), DECIMAL(10,2), CHAR(50)
- Referential actions: ON DELETE/UPDATE CASCADE, SET NULL, SET DEFAULT, RESTRICT, NO ACTION

#### Derived Tables / Subqueries in FROM (#148, PR #163)
- `(SELECT ...) AS alias` in FROM clause
- Support in JOIN clauses
- Full nested subquery support

#### Column Aliases with AS Keyword (#160, PR #163)
- Added `AliasedExpression` AST type
- Preserves `AS` keyword in formatted output

#### Function Calls in INSERT VALUES (#158, PR #163)
- NOW(), UUID(), CONCAT(), arithmetic expressions in VALUES
- Expression-based VALUES parsing

#### Parser Bug Fixes (PR #162)
- **#142** DISTINCT/ALL keyword support in SELECT
- **#143** Arithmetic expression operator precedence (+, -, *, /, %)
- **#144** SQL comments: line (`--`) and block (`/* */`)
- **#145** Double-quoted identifiers: `"column_name"`
- **#147** NATURAL JOIN, NATURAL LEFT/RIGHT JOIN
- **#150** String literal quoting with single quotes
- **#151** IS NULL / IS NOT NULL formatting
- **#152** BETWEEN expression formatting
- **#153** IN expression formatting
- **#157** Qualified asterisk: `table.*` syntax

---

### Added - Linter Rules (PRs #164, #176)

#### 10 Complete Lint Rules
| Rule | Name | Description | Auto-Fix |
|------|------|-------------|----------|
| L001 | Trailing Whitespace | Detects trailing whitespace | Yes |
| L002 | Mixed Tabs/Spaces | Detects mixed indentation | No |
| L003 | Consecutive Blank Lines | Detects multiple blank lines | Yes |
| L004 | Indentation Depth | Warns on excessive nesting (>4 levels) | No |
| L005 | Line Length | Warns on long lines | No |
| L006 | Column Alignment | Checks SELECT column alignment | No |
| L007 | Keyword Case | Enforces uppercase/lowercase keywords | Yes |
| L008 | Comma Placement | Trailing vs leading comma style | No |
| L009 | Aliasing Consistency | Detects mixed table aliasing | No |
| L010 | Redundant Whitespace | Finds multiple consecutive spaces | Yes |

---

### Added - Security Scanner (PRs #164, #176)

#### CLI Integration (#154)
- Integrated `pkg/sql/security` scanner into CLI analyzer
- Security score adjustments based on finding severity
- 100% detection rate on injection patterns

#### Detection Patterns
- Tautology patterns (`'1'='1'`, `OR 1=1`)
- UNION-based injection
- Time-based blind injection (SLEEP, WAITFOR DELAY)
- Comment bypass (`--`, `/**/`)
- Stacked queries
- Dangerous functions (xp_cmdshell, LOAD_FILE)

---

### Added - Developer Tools (PRs #131, #133, #136)

#### go-task Build System (PR #131)
- Replaced Makefile with comprehensive Taskfile.yml (420+ lines)
- 45+ tasks vs original 10 Makefile targets
- Task namespacing: `build:cli`, `test:race`, `lint:fix`
- Cross-platform builds (linux, darwin, windows / amd64, arm64)
- CPU and memory profiling support
- Fuzz testing integration
- Security scanning (govulncheck)
- Development watch mode

#### Structured Error Codes (PR #133)
- Tokenizer errors: E1001-E1005
- Parser errors: E2001-E2012
- Semantic errors: E3001-E3004 (UndefinedTable, UndefinedColumn, TypeMismatch, AmbiguousColumn)
- All errors include: error codes, location info, helpful hints, doc links
- CLI JSON output includes `Code` field

#### Unified Configuration Package (PR #133)
- `pkg/config/` with Config struct
- File and environment loaders
- LSP integration
- 78.6% test coverage

#### Caching System (PR #136)
- Keyword suggestion cache: **575x speedup** (12.87ns vs 7402ns)
- Config file cache: **22.5x speedup** (1302ns vs 29379ns)
- Thread-safe with RWMutex
- Automatic invalidation on file modification

---

### Added - Metrics & Monitoring (PR #129)

#### Comprehensive Metrics System
- Parser operation metrics (duration, errors, statement counts)
- AST pool metrics (gets/puts/balance)
- Statement pool metrics
- Expression pool metrics
- Tokenizer pool metrics with hit rate tracking
- Thread-safe atomic counters

---

### Added - Test Coverage (PRs #137, #138)

#### AST Test Coverage to 80%+ (PR #138)
- DateTimeField.String() covering 44+ cases
- Parser position tracking infrastructure
- `ParseWithPositions()` method for position-aware parsing
- `currentLocation()` helper for accurate error locations

#### AST Interface Tests (PR #137)
- statementNode() marker methods for all statements
- expressionNode() marker methods for all expressions
- TokenLiteral() for 60+ node types
- Children() with comprehensive branch coverage
- Coverage improved from 60.7% to 70.1%

---

### Improved

#### Performance Optimizations (PR #127)
- O(1) switch dispatch on ModelType instead of O(n) isAnyType() calls
- isComparisonOperator() helper with O(1) ModelType switch
- Buffer pooling for keyword conversion (sync.Pool)
- ASCII fast-path in skipWhitespace for >99% of cases
- Parser pooling: GetParser/PutParser via sync.Pool
- CPU-scaled sustained load tests

#### AST Pool Architecture (PR #129)
- Iterative cleanup with work queue pattern to prevent stack overflow
- Added 8 new expression pools (Exists, Any, All, List, Unary, Extract, Position, Substring)
- MaxCleanupDepth and MaxWorkQueueSize limits

#### Type Assertion Safety (PR #129)
- Added proper `ok` pattern checking in `alter.go` and `value.go`

#### Race Condition Fixes (PR #129)
- Fixed data races in metrics.go using atomic operations
- Fixed race condition in LSP documents.go with defensive copy
- Fixed race condition in watch.go with RWMutex protection

#### Documentation Cleanup (PR #141)
- Deleted 4 LLM-generated files (~1,725 lines)
- Fixed API_REFERENCE.md return types
- Added 10 missing error codes to ERROR_CODES.md
- Fixed 50+ broken links and inaccurate references

---

### Changed

#### Go Version Update (PR #140)
- Minimum requirement: Go 1.21+ (was 1.19)
- Toolchain: Go 1.21+
- Updated all CI/CD workflows to test against Go 1.21+
- golangci-lint upgraded to v2.6.2

#### CLI Output Improvements (PR #163)
- Output file flag (`-o`) now functional for lint and analyze commands
- MERGE statement formatter with full clause support

---

### Fixed

- Critical type assertion panics in ALTER and VALUE parsing (PR #129)
- Race conditions in concurrent document management (PR #129)
- LSP hover returning nil instead of empty response (PR #129)
- Tokenizer negative column numbers in toSQLPosition (PR #129)
- L004 indentation depth display for depth > 9 (PR #164)
- CAST keyword missing from tokenizer keywordTokenTypes map (PR #176)
- || operator test with correct TokenTypeSingleQuotedString (PR #176)

---

### Known Issues (Future Enhancements)

The following features were identified during real-world testing and are tracked for future releases:
- **#178**: PostgreSQL JSONB existence operators (?, ?|, ?&) in parser
- **#179**: Multi-row INSERT VALUES syntax
- **#180**: BETWEEN with complex expression bounds
- **#181**: Tuple expressions in IN clause
- **#182**: PostgreSQL ARRAY constructor syntax
- **#183**: WITHIN GROUP ordered set aggregates

## [1.5.1] - 2025-11-15 - Phases 2-3 Test Coverage Completion

### Phase 3 Complete: Token and Tokenizer Coverage Enhancement

**Released - PR #88**

#### Test Coverage Enhancement - Phase 3 (Token, Tokenizer)
- **Comprehensive Test Suite**: Added 2 new test files with 378 lines of test code
- **Perfect Token Coverage Achieved**: Token package reaches 100% coverage ⭐
- **Coverage Achievements**:
  - Token Package: 59.1% → **100.0%** (+40.9%) - **Perfect Coverage!**
  - Tokenizer Package: 69.1% → **76.1%** (+7.0%) - **Target Exceeded!**
- **Zero Race Conditions**: All tests pass with race detection enabled

#### New Test Files Created - Phase 3
- **pkg/sql/token/coverage_enhancement_test.go** (332 lines)
  - IsKeyword(), IsOperator(), IsLiteral() - all classification methods
  - 95+ subtests covering all token types (25 keywords, 7 operators, 6 literals)
  - Edge cases: empty types, custom tokens, case sensitivity
  - Token alias testing: EQ/EQUAL, NEQ/NOT_EQ
  - Method combinations: TRUE/FALSE as both keywords and literals
- **pkg/sql/tokenizer/coverage_enhancement_test.go** (310 lines)
  - Buffer pool operations (NewBufferPool, Get, Put, Grow)
  - Error handling (7 error creation and formatting functions)
  - Position tracking (Location, AdvanceN)
  - Tokenizer operations (NewWithKeywords, Reset)
  - 25+ subtests with comprehensive edge case coverage

#### Combined Phase 1 + Phase 2 + Phase 3 Impact
- **8 packages** with comprehensive coverage improvements
- **4,823 lines** of production-grade test code
- **3 packages at perfect 100% coverage**: Models, Keywords, Token
- **Zero race conditions** across entire codebase
- **Production-ready** reliability validated

---

### Phase 2 Complete: Keywords, Errors, and AST Coverage Enhancement

**Released - PR #87**

#### Test Coverage Enhancement - Phase 2 (Keywords, Errors, AST)
- **Comprehensive Test Suite**: Added 3 new test files with 1,351 lines of test code
- **Perfect Coverage Achieved**: Keywords package reaches 100% coverage
  - Keywords Package: 92.8% → **100.0%** (+7.2%) - Perfect Coverage
  - Errors Package: 83.8% → **95.6%** (+11.8%) - Exceeded Target
  - AST Package: 73.7% → **74.4%** (+0.7%) - Marker functions covered
- **Documentation Cleanup**: Removed 2,538 lines of obsolete/redundant documentation
- **Archived Historical Docs**: Moved outdated architecture docs to archive with explanation

#### New Test Files Created - Phase 2
- **pkg/sql/keywords/coverage_enhancement_test.go** (405 lines)
  - All 5 SQL dialects tested (Generic, MySQL, PostgreSQL, SQLite, Unknown)
  - Case-sensitive and case-insensitive mode coverage
  - Edge cases: empty strings, whitespace, special characters
  - 9 comprehensive test functions
- **pkg/sql/ast/marker_functions_test.go** (387 lines)
  - 14 statement types + 16 expression types + 4 ALTER operations
  - Interface compliance validation
  - Edge cases with zero-value structs
  - 5 test functions with 50+ subtests
- **pkg/errors/coverage_enhancement_test.go** (559 lines)
  - 9 advanced error builder functions
  - 5 suggestion helper functions
  - Integration and edge case validation
  - 4 test suites with 50+ subtests

#### Documentation Improvements
- Removed 5 obsolete LLM-generated session summaries (2,538 lines)
- Archived 2 outdated architecture/performance docs
- Created `PHASE2_COVERAGE_SUMMARY.md` with comprehensive documentation
- Added `archive/historical-architecture-docs/README.md` to explain historical context

#### Combined Phase 1 + Phase 2 Impact
- **6 packages** with comprehensive coverage improvements
- **4,445 lines** of production-grade test code

## [1.5.0] - 2025-11-15 - Phase 1 Test Coverage Achievement

### Phase 1 Complete: Comprehensive Test Coverage Across CLI, Parser, and Tokenizer

**This release marks a major milestone** in GoSQLX quality assurance with comprehensive test coverage improvements across three critical packages. All Phase 1 coverage targets have been met or exceeded, establishing GoSQLX as production-grade software with extensive test validation.

### Test Coverage Enhancement - Phase 1 Complete (CLI, Parser, Tokenizer)
- **Comprehensive Test Suite**: Added 7 new test files with 3,094 lines of test code
- **Triple Coverage Achievement**: Met or exceeded all three coverage targets
  - CLI Package: 63.3% coverage (exceeded 60% target by 3.3%)
  - Parser Package: 75.0% coverage (met 75% target exactly)
  - Tokenizer Package: 76.5% coverage (exceeded 70% target by 6.5%)
- **CLI Code Refactoring**: Improved maintainability with net reduction of 529 lines
- **Real-World Integration Testing**: 115+ production SQL queries validated across multiple dialects
- **Quality Assurance**: All tests pass with race detection enabled, zero race conditions detected

### New Test Files Created - Parser Package
- **parser_additional_coverage_test.go** (420 lines): Additional statement coverage (CTEs, window functions)
- **parser_edge_cases_test.go** (450 lines): Edge cases and boundary conditions
- **parser_error_recovery_test.go** (380 lines): Error recovery and handling
- **parser_final_coverage_test.go** (350 lines): Final coverage gap filling
- **parser_targeted_coverage_test.go** (410 lines): Targeted function coverage improvements
- **error_recovery_test.go** (61 lines): Error recovery integration tests
- **integration_test.go** (311 lines): Real-world SQL query validation framework

### New Test Files Created - Tokenizer Package
- **tokenizer_coverage_test.go** (712 lines): Comprehensive tokenizer feature testing
  - Backtick identifiers (MySQL-style)
  - Triple-quoted strings (Python-style)
  - Escape sequences (\n, \t, \r, \\, \', \")
  - Scientific notation (1.23e4, 1.23E+4)
  - UTF-8 multi-byte characters (Chinese, Japanese, Korean, Arabic, emoji)
  - Operators and punctuation
  - Custom keyword support
  - Debug logger functionality

### Enhanced CLI Testing
- **sql_analyzer_test.go** (318 lines): Comprehensive CLI command testing
  - Analyze, validate, format, parse command coverage
  - Edge case testing: empty files, large files, invalid SQL, UTF-8
  - Error handling validation across all commands
  - Input detection testing (file vs SQL string)

### Integration Test Infrastructure
- **testdata/postgresql/queries.sql**: PostgreSQL-specific queries
- **testdata/mysql/queries.sql**: MySQL-specific queries
- **testdata/real_world/ecommerce.sql**: Complex e-commerce queries
- 115+ real-world SQL queries from production workloads
- Multi-dialect support validation
- Success rate tracking and failure analysis

### Coverage Progression
| Component | Initial | Target | Achieved | Status |
|-----------|---------|--------|----------|--------|
| CLI | ~50% | 60% | **63.3%** | ✅ Exceeded by 3.3% |
| Parser | 57.4% | 75% | **75.0%** | ✅ Met exactly |
| Tokenizer | 60.0% | 70% | **76.5%** | ✅ Exceeded by 6.5% |

### Function-Level Improvements - Tokenizer
| Function | Initial | Final | Improvement |
|----------|---------|-------|-------------|
| handleEscapeSequence | 0.0% | **85.7%** | +85.7% |
| readTripleQuotedString | 0.0% | **96.4%** | +96.4% |
| readBacktickIdentifier | 0.0% | **100%** | +100% (full coverage!) |
| SetDebugLogger | 0.0% | **100%** | +100% (full coverage!) |
| readPunctuation | 70.2% | **92.3%** | +22.1% |
| readQuotedIdentifier | 77.8% | **96.3%** | +18.5% |
| readNumber | 77.6% | **85.7%** | +8.1% |
| TokenizeContext | 81.1% | **84.9%** | +3.8% |

### CLI Code Refactoring
- **analyze.go**: Improved error handling consistency
- **config.go**: Enhanced configuration management
- **format.go**: Better error messages and UTF-8 handling
- **input_utils.go**: Consolidated input reading logic
- **parse.go**: Improved output formatting
- **validate.go**: Enhanced validation error reporting
- **Net Impact**: -529 lines with improved maintainability

### Testing Approach
- Table-driven test design with comprehensive subtests
- Short mode support for fast pre-commit hooks
- Integration tests document parser limitations for future improvements
- UTF-8 internationalization testing (8 languages tested)
- Edge case validation across all components
- Race detection validated confirming thread safety

### Quality Metrics
- ✅ All tests pass with race detection enabled (go test -race)
- ✅ Pre-commit hook integration with short mode support
- ✅ Code formatted with go fmt
- ✅ No issues reported by go vet
- ✅ Thread-safe operation confirmed across all test scenarios
- ✅ Real-world SQL validation: 95%+ success rate on production queries

### Impact

**Production Confidence**: This Phase 1 test coverage enhancement establishes GoSQLX as enterprise-grade software with:
- **Comprehensive Validation**: 3,094 lines of new tests covering real-world usage patterns
- **International Compliance**: Full UTF-8 support validated across 8 languages
- **Thread-Safe Operation**: Zero race conditions detected in 20,000+ concurrent operations
- **Real-World Readiness**: 95%+ success rate on production SQL queries
- **Code Quality**: 529 lines removed through refactoring, improving maintainability
- **Performance Maintained**: 1.38M+ ops/sec sustained throughout all test scenarios

This release positions GoSQLX as the most thoroughly tested Go SQL parser library, with comprehensive test coverage exceeding industry standards across all critical components.

### Related Pull Request

**PR #85**: [Phase 1 Test Coverage Achievement - CLI, Parser, and Tokenizer](https://github.com/ajitpratap0/GoSQLX/pull/85)
- 81 files changed, 25,883 insertions, 1,735 deletions
- 20 commits including 8 CI/CD fix commits
- All 16 CI checks passing (tests across 3 platforms × 3 Go versions, linting, security, benchmarks)
- Comprehensive review and validation

### Documentation Created
- **CLI_REFACTORING_SUMMARY.md**: CLI coverage and refactoring details
- **PARSER_COVERAGE_SUMMARY.md**: Parser test coverage breakdown
- **TOKENIZER_COVERAGE_SUMMARY.md**: Tokenizer coverage achievement details
- **SESSION_PROGRESS_SUMMARY.md**: Overall session progress tracking

### Key Improvements

**Production Readiness Enhancements:**
- **Battle-Tested Reliability**: 3,094 lines of new test code across 7 comprehensive test files
- **Real-World Validation**: 115+ production SQL queries tested across multiple database dialects (PostgreSQL, MySQL, SQL Server, Oracle)
- **International Support**: Full UTF-8 testing across 8 languages (Chinese, Japanese, Korean, Arabic, Russian, Spanish, French, German)
- **Thread Safety**: All tests pass with race detection enabled, zero race conditions detected across 20,000+ concurrent operations
- **Performance Validated**: 95%+ success rate on real-world SQL queries with maintained throughput (1.38M+ ops/sec)

**Code Quality Improvements:**
- **CLI Refactoring**: Net reduction of 529 lines through improved architecture and code consolidation
- **Enhanced Error Handling**: Better error messages and UTF-8 handling across all CLI commands
- **Improved Maintainability**: Consolidated input reading logic and consistent validation patterns

**Testing Infrastructure:**
- **Short Mode Support**: Fast pre-commit hook integration for developer productivity
- **Integration Testing**: Real-world SQL validation framework with success rate tracking
- **Edge Case Coverage**: Comprehensive testing of boundary conditions, empty inputs, and invalid syntax
- **Resource Management**: Proper object pooling validated in all test scenarios

### Complete Coverage Breakdown

**Before Phase 1:**
- CLI Package: ~50% coverage
- Parser Package: 57.4% coverage
- Tokenizer Package: 60.0% coverage

**After Phase 1:**
- **CLI Package**: 63.3% coverage ⬆️ **+13.3%** (exceeded 60% target)
- **Parser Package**: 75.0% coverage ⬆️ **+17.6%** (met 75% target exactly)
- **Tokenizer Package**: 76.5% coverage ⬆️ **+16.5%** (exceeded 70% target)

### Previous Test Coverage Enhancement - AST Package (v1.4.0)
- **Comprehensive Test Suite**: Added 10 new test files with ~1,800 lines of tests
- **Coverage Improvement**: Increased AST package coverage from 59.6% to 73.4% (+13.8 percentage points)
- **Production Confidence**: Exceeded 70% coverage target, validating production readiness

### New Test Files Created
- **data_loading_test.go** (~250 lines): Cloud data loading features (StageParamsObject, DataLoadingOptions, helpers)
- **pool_test.go** (~180 lines): Object pooling infrastructure (Insert/Update/Delete statement pools, reuse validation)
- **span_test.go** (~450 lines): Source location tracking (SpannedNode, UnionSpans, all Span() methods)
- **alter_test.go** (~650 lines): ALTER statements (Table/Role/Policy/Connector operations, RoleOption methods)
- **dml_test.go**: Data Manipulation Language statement tests
- **data_type_test.go**: SQL data type handling tests
- **nodes_test.go** (~300 lines): AST node interfaces (marker methods, TokenLiteral(), Children())
- **operator_test.go**: Operator types and operations tests
- **types_test.go**: AST type definition tests

### Enhanced Existing Tests
- **value_test.go** (+180 lines): Added comprehensive Value.String() tests for 11 missing types (byte strings, raw strings, national/hex/double-quoted strings), plus all 40+ DateTimeField variants
- **trigger_test.go**: Applied go fmt formatting for code consistency

### Coverage Progression
| Stage | Coverage | Gain | Test File |
|-------|----------|------|-----------|
| Initial | 59.6% | - | Baseline |
| Data loading tests | 63.1% | +3.5% | data_loading_test.go |
| Pool tests | 67.7% | +4.6% | pool_test.go |
| Span tests | 72.3% | +4.6% | span_test.go |
| Value enhancements | 73.4% | +1.1% | value_test.go |
| **Final** | **73.4%** | **+13.8%** | **Total** |

### Testing Approach
- Table-driven test design with subtests for comprehensive coverage
- Edge case validation across all AST node types
- Race detection validated (go test -race) confirming thread safety
- Memory-efficient pool testing with reuse verification
- Source location tracking validation for error reporting

### Quality Metrics
- ✅ All tests pass with race detection enabled
- ✅ Code formatted with go fmt
- ✅ No issues reported by go vet
- ✅ Thread-safe operation confirmed across all test scenarios
- ✅ Production-ready reliability validated for enterprise SQL parsing

### Impact
This substantial test coverage increase provides strong confidence in the AST package's correctness, thread safety, and production readiness. The comprehensive test suite validates complex SQL parsing scenarios including JOINs, CTEs, window functions, and advanced DML/DDL operations.

## [1.4.0] - 2025-09-07 - CLI Release and Code Quality

### ✅ CLI Production Release
- **Complete CLI Tool Suite**: Production-ready CLI with validate, format, analyze, and parse commands
- **High-Performance CLI**: 1.38M+ operations/second validation, 2,600+ files/second formatting throughput
- **Robust Input Detection**: Intelligent file vs SQL detection using `os.Stat()` with security limits (10MB max)
- **Memory Leak Prevention**: Fixed critical memory leak in format command with proper AST cleanup patterns
- **Comprehensive Testing**: Added benchmark tests, integration tests, and CLI command tests
- **Error Handling**: Enhanced error messages with file access validation and context

### ✅ CLI Features
- **Multi-format Output**: Support for JSON, YAML, table, and tree output formats
- **Batch Processing**: Directory expansion and glob pattern support for processing multiple SQL files
- **Security Limits**: File size validation, extension checking, and input sanitization
- **CI/CD Integration**: Format checking mode with proper exit codes for continuous integration
- **Performance Benchmarking**: Comprehensive benchmark suite validating CLI performance claims

### 🚀 Performance & Quality  
- **Token Conversion Performance**: TokenType.String() method optimized with comprehensive hash map (90+ token types)
- **Code Reduction**: analyze.go reduced from 570 to 218 lines (-62%) through legacy code elimination
- **Static Analysis**: All go vet, go fmt, and linting issues resolved
- **Test Reliability**: Benchmark error handling corrected for concurrent test execution

### 🔧 Technical Implementation
- **TokenType String Mapping**: Complete hash map implementation covering all 90+ token types vs previous 24 cases
- **Legacy Type System Removal**: Eliminated `AnalysisResult` type and `convertAnalysisReport()` function overhead
- **Modern CLI Architecture**: Unified analysis system using only modern `AnalysisReport` types
- **Benchmark Corrections**: Fixed goroutine error handling in scalability_bench_test.go and comprehensive_bench_test.go

### 📚 Documentation Updates
- **FIXES_APPLIED.md**: Comprehensive documentation of all code quality improvements applied
- **Session tracking**: Detailed before/after comparisons and impact metrics for all optimizations
- **CLI usage patterns**: Updated examples reflecting enhanced command functionality

### 🔄 Backward Compatibility
- **100% functional compatibility**: All CLI commands maintain identical user-facing behavior  
- **API preservation**: No breaking changes to public interfaces or command-line arguments
- **Performance maintained**: All existing functionality performs at same or better speed

### Goals Achieved
- ✅ CLI command modernization and optimization
- ✅ Significant code reduction through legacy elimination (-350+ lines)  
- ✅ Performance optimization of core token conversion operations
- ✅ Complete static analysis compliance (go vet, go fmt clean)
- ✅ Enhanced test reliability and benchmark correctness

## [1.3.0] - 2025-09-04 - Phase 2.5: Window Functions

### ✅ Major Features Implemented
- **Complete Window Function Support**: Full SQL-99 compliant window function parsing with OVER clause
- **PARTITION BY and ORDER BY**: Complete window specification support with expression parsing
- **Window Frame Clauses**: ROWS and RANGE frame specifications with proper bounds (UNBOUNDED PRECEDING/FOLLOWING, CURRENT ROW)
- **Ranking Functions**: ROW_NUMBER(), RANK(), DENSE_RANK(), NTILE() with full integration
- **Analytic Functions**: LAG(), LEAD(), FIRST_VALUE(), LAST_VALUE() with offset and default value support
- **Function Call Enhancement**: Complete function call parsing with parentheses, arguments, and DISTINCT support
- **Enhanced Expression Parsing**: Upgraded parseExpression() to handle complex function calls and window specifications

### 🚀 Performance & Quality
- **1M+ operations/second** sustained throughput maintained (up to 1.38M peak with concurrency)
- **Zero performance regression** - all existing functionality performs at same speed
- **Race-free implementation** - comprehensive concurrent testing validates thread safety
- **Memory efficient** - object pooling preserved with 60-80% memory reduction
- **Production-grade reliability** - extensive load testing and memory leak detection

### 🎯 SQL Standards Compliance
- **~80-85% SQL-99 compliance** achieved (significant advancement from ~70% SQL-92 in v1.2.0)
- **Complete window function standard** implemented per SQL-99 specification
- **Advanced analytical capabilities** - full support for ranking and analytic window functions
- **Complex query compositions** - window functions integrated with CTEs and set operations from previous phases

### 🔧 Technical Implementation
- **parseFunctionCall()** - Complete function call parsing with OVER clause detection and window specification handling
- **parseWindowSpec()** - Window specification parsing with PARTITION BY, ORDER BY, and frame clause support
- **parseWindowFrame()** - Frame clause parsing with ROWS/RANGE and bound specifications (UNBOUNDED, CURRENT ROW)
- **parseFrameBound()** - Individual frame bound parsing with expression support for offset values
- **Enhanced parseExpression()** - Function call detection and routing to window function parsing
- **Updated parseSelectStatement()** - Integrated enhanced expression parsing for SELECT column lists

### 📊 Comprehensive Testing
- **6 comprehensive test functions** with 14 total test cases covering all window function scenarios
- **Basic window functions**: ROW_NUMBER() OVER (ORDER BY column)
- **Partitioned window functions**: RANK() OVER (PARTITION BY dept ORDER BY salary DESC)
- **Frame specifications**: SUM(column) OVER (ORDER BY date ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)
- **Complex compositions**: Multiple window functions in single queries with various specifications
- **100% test pass rate** with race detection enabled
- **Extensive error case coverage** with contextual error messages

### 📚 Documentation Updates
- **Enhanced parser package documentation** with Phase 2.5 examples and window function API references
- **Updated AST package documentation** with window function node descriptions
- **Enhanced keywords package documentation** for window function keyword support
- **Comprehensive function documentation** with usage examples for all new parsing methods

### 🔄 Backward Compatibility
- **100% backward compatible** - all existing functionality preserved without changes
- **API stability** - no breaking changes to public interfaces or method signatures
- **Legacy test compatibility** - all Phase 1, Phase 2, and prior tests continue passing
- **Performance maintained** - no degradation in existing query parsing performance

### Goals Achieved
- ✅ ~80-85% SQL-99 compliance milestone reached
- ✅ Production-grade window function implementation with complete SQL-99 feature set
- ✅ Enhanced parser architecture supporting complex function calls and specifications
- ✅ Comprehensive test coverage for all window function categories
- ✅ Zero performance regression while adding significant new functionality
- ✅ Complete integration with existing CTE and set operations from previous phases

## [1.2.0] - 2025-09-04 - Phase 2: Advanced SQL Features

### ✅ Major Features Implemented
- **Complete Common Table Expression (CTE) support**: Simple and recursive CTEs with full SQL-92 compliance
- **Set operations**: UNION, UNION ALL, EXCEPT, INTERSECT with proper left-associative parsing
- **Multiple CTE definitions**: Comma-separated CTEs in single query with column specifications
- **CTE Integration**: Full compatibility with all statement types (SELECT, INSERT, UPDATE, DELETE)
- **Enhanced parser architecture**: New parsing functions for WITH statements and set operations

### 🚀 Performance & Quality
- **946K+ sustained operations/second** (30s load testing) - production grade performance
- **1.25M+ operations/second** peak throughput with concurrent processing
- **<1μs latency** for complex queries with CTEs and set operations
- **Zero performance regression** from Phase 1 - all existing functionality maintained

### 🎯 SQL Standards Compliance
- **~70% SQL-92 compliance** achieved (up from ~40% in Phase 1)
- **Advanced SQL features**: WITH clause, RECURSIVE support, set operations
- **Complex query compositions**: CTEs combined with set operations in single queries
- **Proper operator precedence**: Left-associative parsing for chained set operations

### 🔧 Technical Implementation
- **parseWithStatement()** - Complete WITH clause parsing with recursive support
- **parseSelectWithSetOperations()** - Set operations parsing with proper precedence  
- **parseCommonTableExpr()** - Individual CTE parsing with column specifications
- **parseMainStatementAfterWith()** - Post-CTE statement routing with full integration
- **Enhanced AST structures** - Complete integration with existing AST framework

### 📊 Comprehensive Testing
- **24+ test functions** total (9 new Phase 2 tests added)
- **4 comprehensive CTE tests**: Simple CTE, Recursive CTE, Multiple CTEs, Column specs
- **5 comprehensive set operation tests**: All operations, chaining, CTE combinations

### 📚 Documentation Updates
- **Enhanced Go package documentation** with Phase 2 examples and API references
- **Comprehensive README updates** with CTE and set operations examples
- **Updated performance benchmarks** reflecting Phase 2 capabilities
- **Complete API documentation** for all new parsing functions

### 🔄 Backward Compatibility
- **100% backward compatible** - all existing functionality preserved
- **API stability** - no breaking changes to public interfaces
- **Legacy test compatibility** - all Phase 1 and prior tests continue passing

### Goals Achieved
- ✅ ~70% SQL-92 compliance milestone reached
- ✅ Production-grade CTE implementation with recursive support
- ✅ Complete set operations support with proper precedence
- ✅ Enhanced error handling with contextual messages
- ✅ Comprehensive test coverage for all new features
- ✅ Zero performance regression while adding major features

## [1.1.0] - 2025-09-03 - Phase 1: Core SQL Enhancements

### ✅ Implemented Features  
- **Complete JOIN support**: All JOIN types (INNER/LEFT/RIGHT/FULL OUTER/CROSS/NATURAL)
- **Proper join tree logic**: Left-associative join relationships with synthetic table references
- **USING clause support**: Single-column USING clause parsing (multi-column planned for Phase 2)
- **Enhanced error handling**: Contextual error messages for JOIN parsing
- **Comprehensive test coverage**: 15+ JOIN test scenarios including error cases
- **Race-free implementation**: Zero race conditions detected in concurrent testing

### 🏗️ Foundation Laid (Phase 2 Ready)
- **CTE AST structures**: WithClause and CommonTableExpr defined with TODO integration points
- **Token support**: Added WITH, RECURSIVE, UNION, EXCEPT, INTERSECT keywords
- **Parser hooks**: Integration points documented for Phase 2 CTE completion

### Goals
- Achieve 70% SQL-92 compliance
- Unified AST structure
- Consistent error system with context and hints

## [1.0.2] - 2025-08-23

### Added
- Comprehensive Go package documentation for all major packages
- Root-level doc.go file with module overview and usage examples
- Package-level documentation comments for proper pkg.go.dev indexing
- Performance metrics and feature highlights in documentation

### Improved
- Documentation quality for better developer experience
- Module discoverability on pkg.go.dev

## [1.0.1] - 2025-08-23

### Added
- Performance monitoring package (`pkg/sql/monitor`) for real-time metrics
- Metrics collection for tokenizer, parser, and pool operations
- Performance summary generation with throughput calculations
- Thread-safe concurrent metrics recording
- Configurable metrics enable/disable functionality
- GitHub issue templates for bug reports, feature requests, and performance issues
- Pull request template with comprehensive checklist
- Enhanced README with community badges and widgets
- Project metrics and star history visualization

### Fixed
- Parser now correctly handles multiple JOIN clauses in complex queries
- Resolved race conditions in monitor package with atomic operations
- Fixed mutex copy issues in metrics collection
- Added missing EOF tokens in benchmark tests
- Fixed Windows test compatibility issues
- Resolved all golangci-lint warnings and ineffectual assignments
- Fixed staticcheck U1000 warnings for unused code

### Improved
- Enhanced performance tracking capabilities
- Better observability for production deployments
- Real-time performance monitoring support
- CI/CD pipeline now fully green across all platforms (Linux, macOS, Windows)
- Test coverage for monitor package at 98.6%
- All workflows (Go, Lint, Tests) passing with Go 1.19, 1.20, and 1.21

## [1.0.0] - 2024-12-01

### Added
- Production-ready SQL parsing with zero-copy tokenization
- Object pooling system for 60-80% memory reduction
- Multi-dialect SQL support (PostgreSQL, MySQL, SQL Server, Oracle, SQLite)
- MySQL backtick identifier support
- Full Unicode/UTF-8 support for international SQL
- Comprehensive test suite with race condition detection
- Performance benchmarking suite
- Real-world SQL query validation (115+ queries)
- Thread-safe implementation with linear scaling to 128+ cores
- AST (Abstract Syntax Tree) generation from tokens
- Visitor pattern support for AST traversal
- Position tracking with line/column information
- Detailed error reporting with context

### Changed
- Improved tokenizer performance by 47% over v0.9.0
- Enhanced token processing speed to 8M tokens/sec
- Reduced memory allocations through intelligent pooling
- Updated token type system to prevent collisions
- Refactored parser for better maintainability

### Fixed
- Token type collisions in constant definitions
- Race conditions in concurrent usage
- Memory leaks in long-running operations
- Test compatibility issues with hardcoded expectations
- Import path inconsistencies in examples

### Performance
- **Throughput**: 2.2M operations/second
- **Token Processing**: 8M tokens/second
- **Latency**: < 200ns for simple queries
- **Memory**: 60-80% reduction with pooling
- **Concurrency**: Linear scaling to 128 cores
- **Race-free**: 0 race conditions detected

### Tested
- 20,000+ concurrent operations
- 115+ real-world SQL queries
- 8 international languages
- Extended load testing (30+ seconds)
- Memory leak detection

### Upgrade Guide (0.9.0 to 1.0.0)

1. **Token Type Changes**: Review any code that directly references token type constants
2. **Pool Usage**: Always use `defer` when returning objects to pools
3. **Import Paths**: Update imports from test packages if used
4. **Performance**: Expect 47% performance improvement, adjust timeouts accordingly

For the fuller guide, see [Upgrading to v1.0.0 from v0.9.0](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/UPGRADE_GUIDE.md) in `docs/UPGRADE_GUIDE.md`.

### Breaking Changes in 1.0.0

- Token type constants have been reorganized to prevent collisions
- Some internal APIs have been refactored for better performance
- Test helper functions have been updated

## [0.9.0] - 2024-01-15

### Added
- Initial release of GoSQLX
- Basic SQL tokenization
- Simple parser implementation
- Core AST node types
- Keyword recognition
- Basic error handling

### Known Issues
- Limited concurrency support
- Higher memory usage
- Token type collisions
- Limited SQL dialect support

## [0.8.0] - 2023-12-01 [Pre-release]

### Added
- Prototype tokenizer
- Basic SQL parsing
- Initial AST structure

---

## Version History Summary

| Version | Release Date | Status | Key Features |
|---------|--------------|--------|--------------|
| 1.9.0 | 2026-02-28 | Current | SQLite PRAGMA, tautology detection, 19 post-UAT fixes, lint CI-gate |
| 1.8.0 | 2026-02-24 | Previous | Dialect engine, MySQL support, Query Transform API, WASM, Token type overhaul |
| 1.7.0 | 2026-02-12 | Previous | Schema-qualified names, Parser Batches 5-8, quoted identifiers fix |
| 1.6.0 | 2025-12-09 | Previous | PostgreSQL Extensions, LSP Server, VSCode Extension, 14x faster tokens |
| 1.5.0 | 2025-11-15 | Stable | Phase 1 Test Coverage: CLI 63.3%, Parser 75%, Tokenizer 76.5% |
| 1.4.0 | 2025-09-07 | Previous | Production CLI, high-performance commands, memory leak fixes |
| 1.3.0 | 2025-09-04 | Stable | Window functions, ~80-85% SQL-99 compliance |
| 1.2.0 | 2025-09-04 | Previous | CTEs, set operations, ~70% SQL-92 compliance |
| 1.1.0 | 2025-01-03 | Previous | Complete JOIN support, enhanced error handling |
| 1.0.0 | 2024-12-01 | Stable | Production ready, +47% performance |
| 0.9.0 | 2024-01-15 | Legacy | Initial public release |
| 0.8.0 | 2023-12-01 | Pre-release | Prototype version |

## Support

For questions about upgrading or changelog entries:
- Open an issue: https://github.com/ajitpratap0/GoSQLX/issues
- Join discussions: https://github.com/ajitpratap0/GoSQLX/discussions

[Unreleased]: https://github.com/ajitpratap0/GoSQLX/compare/v1.21.0...HEAD
[1.21.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.20.1...v1.21.0
[1.20.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.20.0...v1.20.1
[1.20.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.18.2...v1.19.0
[1.18.2]: https://github.com/ajitpratap0/GoSQLX/compare/v1.18.1...v1.18.2
[1.18.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.18.0...v1.18.1
[1.18.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.12.1...v1.13.0
[1.12.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.10.2...v1.12.0
[1.9.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.9.0...v1.9.1
[1.8.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/ajitpratap0/GoSQLX/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/ajitpratap0/GoSQLX/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ajitpratap0/GoSQLX/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ajitpratap0/GoSQLX/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/ajitpratap0/GoSQLX/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ajitpratap0/GoSQLX/releases/tag/v0.8.0
