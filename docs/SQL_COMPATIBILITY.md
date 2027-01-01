# GoSQLX SQL Feature Compatibility Matrix

## Overview

This matrix documents the comprehensive SQL feature support in GoSQLX across different SQL dialects and standards. The testing was conducted using the comprehensive integration test suite with 700+ test cases covering real-world SQL patterns.

### Project corpus results (October 2026)

**These percentages are project-corpus metrics. They are not real-world
coverage and not a measure of how much of a dialect GoSQLX supports.** The
corpus (`testdata/realworld`) contains 2,813 production-style statements: SQL
written by hand to imitate what ORMs, migration tools and applications send,
not SQL collected from production systems or captured from a real database.
The same project authors wrote the corpus and the parser, so a 100% row says
that the statements the project thought of pass; SQL outside the corpus can and
does fail. A statement that the parser keeps as verbatim text (some procedural code)
passes the round-trip check although it was not parsed; see [Verbatim procedural code](#verbatim-procedural-code). Every statement passes
split → dialect-aware parse → format → reparse → format idempotency, plus a
check for dropped SQL words. `testdata/realworld/known_failures.txt` lists no
failures.
These results describe this corpus; they do not establish complete dialect
coverage or database execution equivalence. Some routine and utility statements
retain their text rather than receiving a complete semantic AST.

| Dialect | Passing statements (project corpus) | Known failures | Corpus pass rate |
| --- | ---: | ---: | ---: |
| PostgreSQL | 305 / 305 | 0 | 100% |
| MySQL | 414 / 414 | 0 | 100% |
| MariaDB | 380 / 380 | 0 | 100% |
| SQL Server | 277 / 277 | 0 | 100% |
| Oracle | 368 / 368 | 0 | 100% |
| SQLite | 348 / 348 | 0 | 100% |
| Snowflake | 327 / 327 | 0 | 100% |
| ClickHouse | 394 / 394 | 0 | 100% |

The table totals 2,813 statements and was checked with `scripts/dialect-audit`
at commit `fda9a5ef`. Reproduce one dialect's row from the repository root
(replace `<d>` with a dialect string such as `mysql`); the last line of output
reads, for example:

```text
dialect=mysql total=405 passed=405 failed=0 stages=map[ok:405]
```

The command is:

```sh
go run ./scripts/dialect-audit -dialect <d> testdata/realworld/<d>/*.sql
```

The same command audits your own SQL files. To reproduce the ratchet and every
per-dialect summary at once:

```sh
go test ./pkg/gosqlx -run '^TestRealWorldCorpus$' -count=1
for dir in testdata/realworld/*/; do
  go run ./scripts/dialect-audit -dialect "$(basename "$dir")" "$dir"*.sql
done
```

`TestRealWorldCorpus` is a ratchet against `known_failures.txt`: a statement
that fails and is not listed fails the test, and so does a listed statement
that now passes, so the list can only shrink. Regenerate it with
`go test ./pkg/gosqlx -run TestRealWorldCorpus -update-known-failures`.
`BenchmarkRealWorldParse` and `BenchmarkRealWorldParseFormat` measure the corpus.

SQL Server batch boundaries also have whole-script round-trip tests: the AST
retains each `GO` as a `BatchSeparator`, including its optional repeat count,
and both library and CLI rendering keep it on a separate line. The splitter
removes client directives when returning individual SQL statements, so the
statement-by-statement corpus totals above do not count GO directives.

### Warehouse verification fixtures (v1)

[TestWarehouseV1](../pkg/sql/parser/warehouse_v1_test.go) checks project-written
examples against GoSQLX. The links below identify the syntax references.
The fixture version is independent of database versions and the corpus totals
above. No warehouse engine runs in this test.

| Dialect | Typed SELECT checks | Preserved as utility text |
| --- | --- | --- |
| Snowflake | Two rows from [VALUES](https://docs.snowflake.com/en/sql-reference/constructs/values) with descending order on the outer query | [CREATE SEQUENCE](https://docs.snowflake.com/en/sql-reference/sql/create-sequence) |
| BigQuery | Standalone [GROUP BY ()](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#group_by_clause) and a UTC offset in a [TIMESTAMP literal](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/lexical#timestamp_literals) | [ASSERT](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/debugging-statements#assert) |
| Redshift | [COUNT(ALL expr)](https://docs.aws.amazon.com/redshift/latest/dg/r_COUNT.html) as an aggregate and a [window function](https://docs.aws.amazon.com/redshift/latest/dg/r_WF_COUNT.html), plus distinct counts in [GROUPING SETS](https://docs.aws.amazon.com/redshift/latest/dg/r_GROUP_BY_aggregation-extensions.html) | [UNLOAD](https://docs.aws.amazon.com/redshift/latest/dg/r_UNLOAD.html) |

The test reparses both `AST.SQL()` and formatted SQL in the original dialect.
For utility statements it checks text preservation only. The other two dialects
reject the `ASSERT` and `UNLOAD` examples at the first keyword.

```sh
go test -race ./pkg/sql/parser -run '^TestWarehouseV1$' -count=1
```

### Feature Highlights

#### Snowflake and ClickHouse
- ✅ **Snowflake**: 87/87 of the project's own Snowflake QA corpus pass (a project-corpus metric, not real-world coverage; MATCH_RECOGNIZE, QUALIFY, VARIANT paths, time-travel, LATERAL FLATTEN, stage/stream/task/pipe stubs)
- ✅ **ClickHouse**: 83/83 of the project's own ClickHouse QA corpus pass (a project-corpus metric, not real-world coverage): `ARRAY JOIN`, scalar CTEs, `CREATE MATERIALIZED VIEW`, numeric `SAMPLE ... OFFSET`, `LIMIT offset, count`
- See [Snowflake](#snowflake) and [ClickHouse](#clickhouse) below for per-dialect details

#### SQLite, Security Scanner and Error Codes
- ✅ **SQLite PRAGMA**: Fully parsed - bare (`PRAGMA x`), arg (`PRAGMA x(n)`), and assignment (`PRAGMA x=v`) forms, signed numeric values (`PRAGMA cache_size = -64000`) and single-quoted arguments (kept quoted); `PragmaStatement` AST node
- ✅ **WITHOUT ROWID**: `CREATE TABLE ... WITHOUT ROWID`; reserved keywords now valid as DDL column names
- ✅ **Tautology Detection**: `ScanSQL()` detects `1=1`, `'a'='a'`, `col=col`, `OR TRUE` → CRITICAL severity (`PatternTautology`)
- ✅ **UNION Detection Split**: `PatternUnionInjection` (CRITICAL, system tables + NULL padding) / `PatternUnionGeneric` (HIGH) - eliminates false-positive CRITICAL on legitimate queries
- ✅ **E1009**: `ErrCodeUnterminatedBlockComment` for unterminated `/* ... */` block comments
- ✅ **Dialect Fixes**: MySQL backtick + SQL Server bracket reserved-word identifiers now parsed correctly
- ✅ **Parser Fixes**: KEY/INDEX in qualified names, NATURAL JOIN type, OVER window_name (bare name per SQL:2003 §7.11)

#### Dialect Engine and MySQL Syntax
- ✅ **Dialect Mode Engine**: First-class dialect support with `ParseWithDialect()` - thread dialect through tokenizer and parser
- ✅ **MySQL Syntax Support**:
  - **LIMIT offset, count** - MySQL-style `LIMIT 10, 20`
  - **ON DUPLICATE KEY UPDATE** - MySQL upsert syntax
  - **SHOW statements** - `SHOW TABLES`, `SHOW DATABASES`, `SHOW CREATE TABLE`
  - **DESCRIBE/EXPLAIN** - Table description commands
  - **REPLACE INTO** - MySQL insert-or-replace
  - **UPDATE/DELETE with LIMIT** - MySQL extension
  - **GROUP_CONCAT** - With ORDER BY and SEPARATOR clause
  - **MATCH AGAINST** - Full-text search expressions
  - **REGEXP/RLIKE** - Regular expression operators
  - **INTERVAL number unit** - MySQL-style `INTERVAL 30 DAY`
- ✅ **Query Transform API**: Programmatic SQL rewriting via `pkg/transform/`
- ✅ **Comment Preservation**: Comments survive parse-format round-trips
- ✅ **AST-to-SQL Serialization**: `SQL()` methods on all AST nodes
- ✅ **Dollar-Quoted Strings**: PostgreSQL `$$body$$` and `$tag$body$tag$`
- ✅ **Error Recovery**: Multi-error parsing with `ParseWithRecovery()`
- ✅ **~50% Faster Parsing**: Token type overhaul with O(1) integer comparison
- ✅ **Snowflake Dialect**: Keyword detection and weighted dialect scoring

#### Schema-Qualified Names and PostgreSQL Enhancements
- ✅ **Schema-Qualified Names**: Full support for `schema.table`, `db.schema.table` in all DML/DDL statements
- ✅ **PostgreSQL Enhancements**:
  - **Type Casting** - `::` operator for PostgreSQL-style casts (`SELECT 1::int`)
  - **UPSERT** - `INSERT ... ON CONFLICT DO UPDATE/NOTHING`
  - **Positional Parameters** - `$1`, `$2` style parameter placeholders (PostgreSQL); `?` placeholders for MySQL/MariaDB/SQLite (dialect-gated); `:1`/`:name` bind variables for Oracle (dialect-gated)
  - **Application Parameters** - `?`, `:name`, `%s` and `%(name)s` in every dialect with `--params` or `gosqlx.WithParameters()`, see the [CLI guide](CLI_GUIDE.md#application-parameters)
  - **Jinja and dbt Templates** - `{{ }}`, `{% %}` and `{# #}` kept as written with `--jinja` or `gosqlx.WithJinja()`, see the [CLI guide](CLI_GUIDE.md#jinja-and-dbt-templates)
  - **JSONB Operators** - Additional `@?` and `@@` operators; pgvector `<#>`, network `<<=` / `>>=` and `!~~` / `!~~*`; nested block comments
  - **Regex Operators** - `~`, `~*`, `!~`, `!~*` for pattern matching
- ✅ **ARRAY Constructors**: `ARRAY[1, 2, 3]` expressions with subscript/slice operations
- ✅ **WITHIN GROUP** - Ordered-set aggregate functions
- ✅ **INTERVAL Expressions** - `INTERVAL '1 day'` temporal literals, plus the ANSI qualifier form `INTERVAL '1' DAY` / `INTERVAL '1-2' YEAR TO MONTH`
- ✅ **FOR UPDATE/SHARE** - Row-level locking clauses, including several clauses in one query (`FOR SHARE OF t1 FOR UPDATE OF t2`) and `OF` targets such as `OF t.col` (Oracle)
- ✅ **Parenthesized comma table list** - `FROM (t1, t2) JOIN t3 ON ...` parses for MySQL and MariaDB only; every other dialect returns E4001. `GROUP BY DISTINCT` parses for PostgreSQL and the generic dialect only.
- ✅ **Multi-row INSERT** - `INSERT INTO t VALUES (1), (2), (3)` batch inserts

#### PostgreSQL Extensions and SQL Standards
- ✅ **PostgreSQL Extensions**:
  - **LATERAL JOIN** - Correlated subqueries and table functions in FROM/JOIN clauses. Table function calls in FROM/JOIN parse for every dialect, including the generic dialect and the default (no dialect) parser
  - **Table Function Aliases** - Column alias lists and `WITH ORDINALITY` on FROM/JOIN table functions: `unnest(arr) AS g(elem)`, `generate_series(1, 3) WITH ORDINALITY AS s(n, idx)`. `WITH ORDINALITY` is PostgreSQL-only.
  - **Composite Field Access** - `(get_item(payload)).name`, `(payload).*`, quoted fields and chained field/subscript access such as `(payload).items[1].name` and `(items)[1].name`. Any keyword, reserved ones included, is accepted as a field name, e.g. `(payload).order`. Field access parses for PostgreSQL, BigQuery, the generic dialect and the default (no dialect) parser; MySQL, MariaDB, SQL Server, SQLite, Oracle, Snowflake, ClickHouse and Redshift reject it with E4001.
  - **JSON/JSONB Operators** - Complete operator set (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?|`, `?&`, `#-`)
  - **DISTINCT ON** - PostgreSQL-specific row selection
  - **FILTER Clause** - Conditional aggregation (SQL:2003)
  - **Aggregate ORDER BY** - Ordering within aggregate functions
  - **RETURNING Clause** - Return modified rows from INSERT/UPDATE/DELETE
- ✅ **SQL Standards**:
  - **FETCH FIRST n ROWS** - Standard row limiting (SQL-99 F861)
  - **FETCH WITH TIES** - Include tied rows (SQL-99 F862)
  - **OFFSET-FETCH** - Standard pagination
  - **TRUNCATE TABLE** - SQL:2008 table truncation
  - **Materialized CTE Hints** - CTE optimization

#### Core SQL Features
- ✅ **MERGE Statements** (SQL:2003 F312)
- ✅ **GROUPING SETS, ROLLUP, CUBE** (SQL-99 T431)
- ✅ **Materialized Views** (CREATE, DROP, REFRESH)
- ✅ **Table Partitioning** (RANGE, LIST, HASH)
- ✅ **NULLS FIRST/LAST** (SQL-99 F851)
- ✅ **Advanced Operators** (BETWEEN, IN, LIKE, IS NULL)
- ✅ **Comprehensive Subqueries** (Scalar, Table, Correlated, EXISTS)
- ✅ **Window Functions** - Complete SQL-99 support (ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, etc.)
- ✅ **SQL Injection Detection** (`pkg/sql/security` package)

## Legend

- ✅ **Full Support**: Complete parsing and AST generation with validation
- ⚠️ **Partial Support**: Basic syntax recognition, limited semantic validation
- ❌ **Not Supported**: Feature not recognized or causes parsing errors
- 🔧 **Syntax Only**: Recognizes syntax but no semantic validation

## Core SQL Features Support Matrix

### Data Manipulation Language (DML)

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **SELECT** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Basic WHERE clauses | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Complex WHERE (nested) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| ORDER BY | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| GROUP BY | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| HAVING | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| DISTINCT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| LIMIT/TOP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| FETCH FIRST (SQL-99 F861) | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| FETCH WITH TIES (SQL-99 F862) | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| OFFSET-FETCH pagination | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| **INSERT** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| INSERT VALUES | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| INSERT SELECT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Multi-row INSERT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **UPDATE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| UPDATE with JOIN | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| Multi-table UPDATE | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 80% |
| **DELETE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| DELETE with JOIN | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| **TRUNCATE** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| TRUNCATE with CASCADE | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 90% |
| **MERGE** (SQL:2003 F312) | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| MERGE WHEN MATCHED | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| MERGE WHEN NOT MATCHED | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| **RETURNING Clause** (PostgreSQL) | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| INSERT...RETURNING | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| UPDATE...RETURNING | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| DELETE...RETURNING | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 95% |

### Data Definition Language (DDL)

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **CREATE TABLE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Column definitions | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Primary keys | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Foreign keys | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Unique constraints | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Check constraints | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| Constraint characteristics (`[NOT] DEFERRABLE`, `INITIALLY`, `MATCH FULL\|PARTIAL\|SIMPLE`) | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 90% |
| `NOT VALID`, `NO INHERIT`, `INCLUDE (cols)`, `UNIQUE\|PRIMARY KEY USING INDEX name`, `EXCLUDE [USING m] (e WITH op) [WHERE (p)]` | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 90% |
| `ENABLE\|DISABLE [VALIDATE\|NOVALIDATE]`, `USING INDEX`, `DEFAULT ON NULL`, `INVISIBLE` | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 90% |
| `ON CONFLICT` actions, `PRIMARY KEY ASC\|DESC` | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ Full | 90% |
| Index options (`COMMENT`, `VISIBLE`/`INVISIBLE`, `WITH PARSER`, `KEY_BLOCK_SIZE`), `WITHOUT OVERLAPS` (MariaDB), `COMPRESSED` (MariaDB), `CHECK ... [NOT] ENFORCED` | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ Full | 90% |
| `WITH (index options)`, `ON filegroup`, `DEFAULT expr FOR col`, `SPARSE`, `GENERATED ALWAYS AS ROW START\|END [HIDDEN]` (the `PERIOD FOR SYSTEM_TIME` clause is a separate feature) | ❌ | ❌ | ✅ | ❌ | ❌ | ✅ Full | 90% |
| **ALTER TABLE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| ADD COLUMN | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| DROP COLUMN | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| MODIFY COLUMN | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| **DROP TABLE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **CREATE INDEX** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Unique indexes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Partial indexes | ✅ | ❌ | ⚠️ | ❌ | ✅ | ⚠️ Partial | 40% |
| **CREATE VIEW** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **CREATE MATERIALIZED VIEW** | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| REFRESH MATERIALIZED VIEW | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 95% |
| **TABLE PARTITIONING** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| PARTITION BY RANGE | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| PARTITION BY LIST | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| PARTITION BY HASH | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| SUBPARTITION BY (MySQL, Oracle) | ❌ | ✅ | ❌ | ✅ | ❌ | ✅ Full | 90% |
| Physical clauses: SQL Server `ON filegroup` / `TEXTIMAGE_ON`, Oracle `STORAGE` / `COMPRESS FOR` / `ORGANIZATION EXTERNAL` / `LOB ... STORE AS`, Redshift `DISTSTYLE` / `DISTKEY` / `SORTKEY` | - | - | - | - | - | ✅ Parsed and kept by `format` | - |

View, sequence and ALTER details:

- **View options**: `WITH SCHEMABINDING | ENCRYPTION | VIEW_METADATA` (SQL Server, also after `CREATE OR ALTER`), `COMMENT = '...'` and `COPY GRANTS` (Snowflake), `[NON]EDITIONABLE` and `EDITIONING` (Oracle), `WITH READ ONLY | CHECK OPTION [CONSTRAINT name]` (Oracle), `WITH NO SCHEMA BINDING` (Redshift), and a `VALUES (...)` view body.
- **Oracle materialized views**: `REFRESH FAST | COMPLETE | FORCE`, `ON DEMAND | COMMIT`, `START WITH expr` and `NEXT expr` are parsed; the schedule is written back after the other REFRESH words (`REFRESH FAST WITH PRIMARY KEY START WITH ... NEXT ...`), which Oracle accepts in any order. `CREATE MATERIALIZED VIEW LOG ON ...` and `DROP MATERIALIZED VIEW LOG ON ...` parse to `MaterializedViewLogStatement`.
- **ALTER**: `ALTER SYSTEM SET | RESET` (PostgreSQL) and `ALTER PACKAGE name COMPILE [BODY]` (Oracle) are kept as written; Oracle `ALTER TABLE ... SET UNUSED`, `DROP UNUSED COLUMNS` and `MERGE PARTITIONS p1, p2 INTO PARTITION p3`, MariaDB `ALTER TABLE t WAIT n | NOWAIT`, Snowflake `ALTER TABLE t ALTER | MODIFY (c SET DATA TYPE ...)`, PostgreSQL `ALTER COLUMN c SET DATA TYPE t COLLATE c` and Redshift `ALTER TABLE ... APPEND FROM src` are parsed.

### JOIN Operations

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **INNER JOIN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **LEFT JOIN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **RIGHT JOIN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **FULL OUTER JOIN** | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 85% |
| **CROSS JOIN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NATURAL JOIN** | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ Full | 95% |
| Multiple table JOINs | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Self JOINs | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| Parenthesized JOIN groups (left-nested, e.g. MySQL view output) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| **LATERAL JOIN** (PostgreSQL) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 95% |
| LATERAL with LEFT JOIN | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 95% |
| LATERAL with INNER JOIN | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 95% |
| LATERAL with CROSS JOIN | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 95% |
| JOIN with USING clause | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ Full | 95% |

### Subqueries

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **Scalar subqueries** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **Table subqueries** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **Correlated subqueries** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **EXISTS** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NOT EXISTS** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **IN (subquery)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **ANY/SOME** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| **ALL** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |

### Aggregate Functions

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **COUNT** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **SUM** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **AVG** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **MIN/MAX** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **FILTER Clause** (SQL:2003) | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 95% |
| COUNT(*) FILTER (WHERE...) | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 95% |
| Aggregate ORDER BY (PostgreSQL) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 95% |
| **GROUP_CONCAT** | ❌ | ✅ | ❌ | ❌ | ✅ | ✅ Full | 95% |
| **STRING_AGG** | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| **ARRAY_AGG** | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ Full | 90% |

## Advanced SQL Features

### Common Table Expressions (CTEs)

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **Basic CTE** (WITH clause) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **Multiple CTEs** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **Recursive CTE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **CTE in INSERT ... SELECT** (`INSERT INTO t WITH c AS (...) SELECT ...`) | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ Full | 95% |
| **Nested CTEs** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| **Materialized CTE Hints** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 90% |
| WITH...AS MATERIALIZED | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 90% |
| WITH...AS NOT MATERIALIZED | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ Full | 90% |

### Window Functions

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **ROW_NUMBER()** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **RANK()** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **DENSE_RANK()** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NTILE()** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **LAG/LEAD** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **FIRST_VALUE/LAST_VALUE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NTH_VALUE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| **PARTITION BY** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **ORDER BY in window** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **ROWS frame** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| **RANGE frame** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| Frame UNBOUNDED PRECEDING | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| Frame UNBOUNDED FOLLOWING | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| Frame CURRENT ROW | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 95% |
| Frame N PRECEDING/FOLLOWING | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| **GROUPS frame** | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 90% |
| Frame EXCLUDE (CURRENT ROW/GROUP/TIES/NO OTHERS) | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 90% |

### Set Operations

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **UNION** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **UNION ALL** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **INTERSECT** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| **EXCEPT/MINUS** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |
| Parenthesized set-operation operands | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| Set operation / WITH / double-parenthesized query as derived table | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 90% |

Engine columns describe the current database releases: MySQL 8.0.31+ and
SQLite support `INTERSECT` and `EXCEPT` (`MINUS` is Oracle-only syntax, which GoSQLX also
accepts for Snowflake); SQLite 3.35+ supports `RETURNING`, 3.39+ `RIGHT`/`FULL OUTER JOIN`,
3.30+ `NULLS FIRST/LAST` and 3.44+ `string_agg`; SQLite has no `TRUNCATE`.

Parenthesized operands such as `(SELECT ... ORDER BY a LIMIT 5) UNION ALL (SELECT ...)` and
`SELECT ... EXCEPT (SELECT ... UNION SELECT ...)` keep their parentheses when rendered. An
`ORDER BY`/`LIMIT` written after a parenthesized query is accepted when it can be represented
without changing meaning (for example `(SELECT 1) ORDER BY 1`); a second `ORDER BY`/`LIMIT`
level over a parenthesized query that already has one, such as
`(SELECT a FROM t ORDER BY a LIMIT 10) ORDER BY b`, returns `E4001` (unsupported feature).

### Grouping Operations (SQL-99 T431)

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **GROUPING SETS** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| **ROLLUP** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| **CUBE** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 95% |
| Combined GROUPING SETS | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |
| GROUPING() function | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ Full | 90% |

### ORDER BY Extensions (SQL-99 F851)

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **NULLS FIRST** | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 95% |
| **NULLS LAST** | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 95% |
| Multiple columns with NULLS | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ Full | 90% |

### Expression Operators

| Feature | PostgreSQL | MySQL | SQL Server | Oracle | SQLite | GoSQLX Parser | Test Coverage |
|---------|------------|-------|------------|--------|--------|---------------|---------------|
| **BETWEEN...AND** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NOT BETWEEN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **BETWEEN SYMMETRIC / ASYMMETRIC** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ PostgreSQL and generic | 100% |
| **WHERE CURRENT OF cursor** (UPDATE, DELETE) | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ Full | 100% |
| **MEMBER OF (json_array)** | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ MySQL and generic | 100% |
| **= ANY (expr, expr, ...)** | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ Oracle and generic | 100% |
| **IS [NOT] NAN / INFINITE** | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ Oracle and generic | 100% |
| **IS [NOT] JSON [VALUE\|ARRAY\|OBJECT\|SCALAR]** | ✅ (16+) | ❌ | ❌ | ✅ | ❌ | ✅ PostgreSQL, Oracle and generic | 100% |
| **(a, b) OVERLAPS (c, d)** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ PostgreSQL and generic | 100% |
| **OPERATOR(schema.op)** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ PostgreSQL and generic | 100% |
| **IN (list)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **IN (subquery)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NOT IN** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **LIKE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **NOT LIKE** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **IS NULL** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **IS NOT NULL** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ Full | 100% |
| **IS TRUE/FALSE** | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ Full | 90% |

## Dialect-Specific Features

**Note**: This section documents dialect-specific features where "Support Level" refers to the native database's support, while "GoSQLX Parser" and "Test Coverage" indicate GoSQLX implementation status. Rows marked 🔧 Syntax are recognised but not analysed semantically. The statements of stored routines, triggers, events and procedural blocks are parsed where the parser models them and kept as verbatim text otherwise; see [Verbatim procedural code](#verbatim-procedural-code).

### PostgreSQL-Specific Features

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **Arrays** | ✅ Full | 🔧 Syntax | 40% | Keyword recognition only |
| **JSON/JSONB Types** | ✅ Full | ✅ Full | 95% | Full type support |
| **JSON -> Operator** | ✅ Full | ✅ Full | 95% | Extract JSON field as JSON |
| **JSON ->> Operator** | ✅ Full | ✅ Full | 95% | Extract JSON field as text |
| **JSON #> Operator** | ✅ Full | ✅ Full | 95% | Extract nested JSON path as JSON |
| **JSON #>> Operator** | ✅ Full | ✅ Full | 95% | Extract nested JSON path as text |
| **JSON @> Operator** | ✅ Full | ✅ Full | 95% | Contains (left contains right) |
| **JSON <@ Operator** | ✅ Full | ✅ Full | 95% | Contained by (left contained by right) |
| **JSON ? Operator** | ✅ Full | ✅ Full | 95% | Key exists |
| **JSON ?| Operator** | ✅ Full | ✅ Full | 95% | Any key exists |
| **JSON ?& Operator** | ✅ Full | ✅ Full | 95% | All keys exist |
| **JSON #- Operator** | ✅ Full | ✅ Full | 95% | Delete path |
| **DISTINCT ON** | ✅ Full | ✅ Full | 95% | SELECT DISTINCT ON (columns) ORDER BY... |
| **FILTER Clause** | ✅ Full | ✅ Full | 95% | Aggregate FILTER (WHERE condition) |
| **Aggregate ORDER BY** | ✅ Full | ✅ Full | 95% | string_agg(col, ',' ORDER BY col) |
| **RETURNING Clause** | ✅ Full | ✅ Full | 95% | INSERT/UPDATE/DELETE RETURNING |
| **Full-text search** | ✅ Full | 🔧 Syntax | 30% | tsvector, tsquery types |
| **LATERAL Joins** | ✅ Full | ✅ Full | 95% | Full support with LEFT/INNER/CROSS variants |
| **Custom operators** | ✅ Full | ⚠️ Partial | 30% | Basic operator recognition |
| **Dollar quoting** | ✅ Full | ✅ Full | 90% | `$$body$$` and `$tag$body$tag$` (since v1.8.0). MySQL and MariaDB have no dollar-quoted string values: there it delimits only a JavaScript routine body (`AS $$ .. $$`) and is a syntax error elsewhere |

### MySQL-Specific Features

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **SHOW statements** | ✅ Full | ✅ Full | 95% | SHOW TABLES, DATABASES, CREATE TABLE (since v1.8.0) |
| **DESCRIBE/EXPLAIN** | ✅ Full | ✅ Full | 95% | Table description commands (since v1.8.0) |
| **REPLACE INTO** | ✅ Full | ✅ Full | 95% | MySQL insert-or-replace (since v1.8.0) |
| **ON DUPLICATE KEY UPDATE** | ✅ Full | ✅ Full | 95% | MySQL upsert syntax (since v1.8.0) |
| **LIMIT offset, count** | ✅ Full | ✅ Full | 95% | MySQL-style `LIMIT 10, 20` (since v1.8.0) |
| **UPDATE/DELETE with LIMIT** | ✅ Full | ✅ Full | 90% | MySQL extension (since v1.8.0) |
| **GROUP_CONCAT** | ✅ Full | ✅ Full | 95% | With ORDER BY and SEPARATOR (since v1.8.0) |
| **MATCH/AGAINST** | ✅ Full | ✅ Full | 95% | Full-text search (since v1.8.0) |
| **REGEXP/RLIKE** | ✅ Full | ✅ Full | 90% | Regular expression operators (since v1.8.0) |
| **INTERVAL number unit** | ✅ Full | ✅ Full | 90% | MySQL-style `INTERVAL 30 DAY` (since v1.8.0) |
| **IF()/REPLACE() as functions** | ✅ Full | ✅ Full | 85% | Keywords usable as function names (since v1.8.0) |
| **Storage engines** | ✅ Full | 🔧 Syntax | 80% | ENGINE=InnoDB syntax |
| **Index hints** | ✅ Full | ✅ Full | 75% | USE/IGNORE/FORCE INDEX |
| **Partitioning** | ✅ Full | 🔧 Syntax | 70% | PARTITION BY syntax |
| **AUTO_INCREMENT** | ✅ Full | ✅ Full | 95% | Column property |
| **Backtick identifiers** | ✅ Full | ✅ Full | 100% | `` `table`.`column` `` syntax |
| **Multi-part column references** | ✅ Full | ✅ Full | 95% | `` `db`.`table`.`column` `` and `db.table.*` (#521) |
| **`\|\|` as logical OR** | ✅ Full | ✅ Full | 95% | MySQL/MariaDB default; see below (#781) |

#### `||` operator in MySQL and MariaDB

In MySQL and MariaDB `||` is a synonym for `OR` unless the server runs with the
`PIPES_AS_CONCAT` SQL mode. GoSQLX follows the server default:

- With the `mysql` or `mariadb` dialect, `a = 1 || b` parses as `(a = 1) OR b`,
  with `OR` precedence (looser than `AND`, `NOT`, comparisons and arithmetic).
  The AST is the same as for the `OR` keyword
  (`BinaryExpression{Operator: "OR"}`), so linter rules, the security scanner
  and other analysis see an `OR`. The node also sets `PipesOr: true`, and
  `SQL()`, the formatter, the CLI and LSP formatting write `||` back, so
  formatting never changes the meaning for a server that runs with
  `PIPES_AS_CONCAT`.
- To mirror `PIPES_AS_CONCAT`, pass `parser.WithPipesAsConcat()` (or
  `gosqlx.WithPipesAsConcat()` with `gosqlx.ParseTree`); `||` is then string
  concatenation. The CLI, LSP and linter configuration do not expose this
  option yet, so with `--dialect mysql` they analyse `||` as `OR` (for example
  OR-based lint rules may report a concatenation).
- Precedence in the opt-in mode differs from MySQL: MySQL gives `||` under
  `PIPES_AS_CONCAT` a precedence between `^` and the unary operators, tighter
  than `*`, `/`, `+` and `-`. GoSQLX places concatenation just below `+` and
  `-`, so `a + b || c` parses as `(a + b) || c`, while MySQL reads
  `a + (b || c)`. Parenthesise mixed arithmetic and concatenation.
- Every other dialect (PostgreSQL, SQL Server, Oracle, SQLite, Snowflake,
  ClickHouse, and no dialect) always parses `||` as concatenation.
- Transpiling from any of those dialects to MySQL or MariaDB rewrites `a || b`
  to `CONCAT(a, b)`. Transpiling from MySQL or MariaDB to any of them writes a
  `||` OR as `OR`; between MySQL and MariaDB it stays `||`.

```go
// MySQL default: || is logical OR
p := parser.NewParser(parser.WithDialect("mysql"))

// MySQL with PIPES_AS_CONCAT: || is concatenation
p2 := parser.NewParser(parser.WithDialect("mysql"), parser.WithPipesAsConcat())

tree, err := gosqlx.ParseTree(ctx, sql,
    gosqlx.WithDialect("mysql"), gosqlx.WithPipesAsConcat())
```

Before v1.16.0 (#781), `||` was concatenation in every dialect, including MySQL and MariaDB.

### MariaDB-Specific Features

MariaDB inherits all MySQL features (SHOW, DESCRIBE, REPLACE INTO, ON DUPLICATE KEY UPDATE, GROUP_CONCAT, MATCH/AGAINST, REGEXP/RLIKE, backtick identifiers, etc.) and adds the following extensions:

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **CREATE SEQUENCE** | ✅ Full | ✅ Full | 95% | `[OR REPLACE] [TEMPORARY] SEQUENCE [IF NOT EXISTS] [db.]name`, sequence options, then table options (`ENGINE=InnoDB`, `COMMENT='...'`). Not parsed: `AS <type>` |
| **DROP SEQUENCE** | ✅ Full | ✅ Full | 95% | DROP SEQUENCE [IF EXISTS] name [, name ...] |
| **ALTER SEQUENCE** | ✅ Full | ✅ Full | 90% | RESTART, RESTART [WITH] n, and all options |
| **Sequence options** | ✅ Full | ✅ Full | 95% | START [WITH \| =] n, INCREMENT [BY \| =] n, MINVALUE / MAXVALUE [=] n, NO MINVALUE / NOMINVALUE, NO MAXVALUE / NOMAXVALUE, CACHE [=] n, NOCACHE, CYCLE, NOCYCLE, RESTART. Numbers may be signed (`START WITH -1`). Output is normalised to `START WITH`, `INCREMENT BY`, `NO MINVALUE` |
| **NEXT VALUE FOR / NEXTVAL / LASTVAL / SETVAL** | ✅ Full | ✅ Full | — | `SELECT NEXT VALUE FOR s`, `NEXTVAL(s)`, `LASTVAL(s)`, `SETVAL(s, n)`; `PREVIOUS VALUE FOR` below |
| **FOR SYSTEM_TIME AS OF** | ✅ Full | ✅ Full | 95% | Point-in-time query on system-versioned tables; the point is any arithmetic expression (`AS OF NOW() - INTERVAL 1 DAY`) or `TRANSACTION n` (MariaDB). The `TIMESTAMP (expr)` form is not parsed |
| **FOR SYSTEM_TIME BETWEEN** | ✅ Full | ✅ Full | 95% | Range query on system-versioned tables; each bound may be `TRANSACTION n` (MariaDB) |
| **FOR SYSTEM_TIME FROM/TO** | ✅ Full | ✅ Full | 95% | Range query (inclusive/exclusive); each bound may be `TRANSACTION n` (MariaDB) |
| **FOR SYSTEM_TIME ALL** | ✅ Full | ✅ Full | 95% | All rows including historical |
| **FOR PORTION OF** (UPDATE/DELETE) | ✅ Full | ✅ Full | — | `UPDATE t FOR PORTION OF p FROM ... TO ... SET ...` and `DELETE FROM t FOR PORTION OF p FROM ... TO ...` |
| **WITH SYSTEM VERSIONING** | ✅ Full | ✅ Full | 90% | CREATE TABLE ... WITH SYSTEM VERSIONING, `ALTER TABLE ... ADD/DROP SYSTEM VERSIONING`, `GENERATED ALWAYS AS ROW START/END`, `PARTITION BY SYSTEM_TIME` |
| **PERIOD FOR** | ✅ Full | ✅ Full | 85% | Application-time period definitions in CREATE TABLE and `ALTER TABLE ADD/DROP PERIOD FOR` |
| **DESCRIBE / DESC** | ✅ Full | ✅ Full | 95% | `DESCRIBE t`, `DESC db.t`, the column argument (`DESC t col`, `DESC t 'c%'`) and `DESCRIBE <statement>` (parsed as `EXPLAIN`) |
| **CONNECT BY** (Oracle-style) | ❌ Not a MariaDB feature | 🔧 Syntax | 90% | MariaDB servers have no `START WITH ... CONNECT BY` hierarchical query (recursive CTEs are the MariaDB way). GoSQLX accepts the Oracle form under `--dialect mariadb` (`START WITH`, `CONNECT BY [NOCYCLE] PRIOR`), so a script that parses here can still fail on a real MariaDB server |
| **Stored procedures, functions, triggers, events** | ✅ Full | 🔧 Syntax | — | Procedures, functions and events are accepted as verbatim text (`UtilityStatement`); the body is not parsed. `CREATE TRIGGER` parses to `CreateTriggerStatement` with a single-statement body parsed and a `BEGIN ... END` body kept as text. `validate` reports verbatim bodies as not fully checked, and `validate --strict` fails. See [Verbatim procedural code](#verbatim-procedural-code) |
| **Dynamic-column values** | ✅ Full | ✅ Full | — | `COLUMN_CREATE('a', 1, 'b', 'x' AS CHAR)`, `COLUMN_ADD(d, 'a', 1 AS INTEGER)`, `COLUMN_GET(d, 'a' AS CHAR)`; the `AS type` is kept |
| **PREVIOUS VALUE FOR** | ✅ Full | ✅ Full | — | `PREVIOUS VALUE FOR seq` (`NextValueForExpression.Previous`); a column named `previous` stays an identifier. Parse and format only: `transpile` refuses it for other targets |
| **ODBC escapes** | ✅ Full | ✅ Full | — | `{d '...'}`, `{t '...'}`, `{ts '...'}`, `{fn NOW()}` (MySQL and MariaDB). Parse and format only: `transpile` refuses them for other targets |

### SQL Server-Specific Features

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **MERGE** | ✅ Full | ✅ Full | 95% | MERGE statements with WHEN clauses |
| **Compound assignment** (`+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `^=`, `\|=`) | ✅ Full | ✅ Full | — | In `UPDATE` and `MERGE` SET lists. Transpiling writes `a += 1` as `a = a + (1)` and translates or refuses that expression |
| **PIVOT/UNPIVOT** | ✅ Full | ✅ Full | — | Parsed and rendered since v1.14.0 (`FROM s PIVOT (...) AS p`). Also parsed for Oracle, Snowflake, BigQuery and Redshift: PIVOT/UNPIVOT is gated on the dialect capability `SupportsPivotUnpivot`. A bare table alias spelled `pivot`, `unpivot` or `qualify` is read as the clause in those dialects; write `AS pivot` (format does) |
| **CROSS/OUTER APPLY** | ✅ Full | ✅ Full | — | `CROSS APPLY f(t.id) x`, `OUTER APPLY (SELECT ...) y` and `CROSS APPLY OPENJSON(...) WITH (...)` parse and format back as written |
| **TRY/CATCH** | ✅ Full | ✅ Full | — | `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` parses to `ast.TryCatchStatement` since v1.19.0. `gosqlx format`, the LSP formatter and transpile print the typed node and end each statement inside it with `;` |
| **Procedures, functions, triggers** | ✅ Full | ✅ Full | — | `CREATE [OR ALTER]` and `ALTER` `PROCEDURE`, `PROC` and `FUNCTION` parse to `ast.CreateRoutineStatement` since v1.21.0, with typed parameters and body statements, inline table-valued functions and `EXTERNAL NAME` included. `CREATE TRIGGER` parses to `ast.CreateTriggerStatement` since v1.19.0. A body statement the parser does not model stays verbatim text. See [Verbatim procedural code](#verbatim-procedural-code) |
| **HierarchyID** | ✅ Full | 🔧 Syntax | 20% | Data type recognition |
| **T-SQL functions** | ✅ Full | ⚠️ Partial | 40% | Subset of T-SQL functions |
| **Procedural statements** | ✅ Full | ✅ Full | — | `IF`/`ELSE`, `WHILE`, `DECLARE`, `SET @v`, `PRINT`, `RETURN`, `THROW`, `RAISERROR`, `WAITFOR DELAY\|TIME` and `EXEC` parse to typed nodes since v1.20.0, and `BREAK` and `CONTINUE` since v1.21.0. A form outside the typed grammar stays verbatim text, as do cursor operations, `GOTO` and labels |
| **BEGIN ... END blocks** | ⚠️ Partial | ⚠️ Partial | — | Parsed to `ast.BlockStatement` since v1.19.0, with the statements inside parsed as ordinary statements. `BEGIN TRAN[SACTION]` is unchanged |
| **Static and method calls** | ✅ Full | ✅ Full | — | `geography::Point(1, 2, 4326).STDistance(g)`, `dbo.MyType::Parse('x')`, CLR properties such as `geography::Point(1, 2, 4326).Lat`, `@g.Lat` and `(t.geo).Lat`, `@x.value('(/a)[1]', 'int')`, `CAST(x AS xml).value(...)` are written back as they were; `type::Member(args)` is no longer rewritten to a `CAST`. SQL Server has no `::` cast, so `x::int`, `x::varchar(10)` and `t.x::Foo(1)` are static members of the type named before `::` and are written back as written. Parse and format only: `transpile` refuses it for other targets |
| **$PARTITION, TOP (subquery)** | ✅ Full | ✅ Full | — | `$PARTITION.pf(x)` and `TOP (SELECT ...)` |

### Oracle-Specific Features

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **CONNECT BY** | ✅ Full | ✅ Full | — | `START WITH`, `CONNECT BY [NOCYCLE]` with general expressions |
| **PRIOR operator** | ✅ Full | ✅ Full | — | Prefix operator (`CONNECT BY PRIOR id = parent_id + 1`); a column named `prior` stays an identifier |
| **DECODE function** | ✅ Full | ⚠️ Partial | 40% | Recognized as function, no special handling |
| **NVL/NVL2** | ✅ Full | ⚠️ Partial | 40% | Recognized as function, no special handling |
| **PL/SQL blocks** (anonymous `BEGIN ... END;`, `DECLARE ... BEGIN ... END;`) | ✅ Full | ✅ Full | — | A `UtilityStatement` whose `Body` holds the declarations, statements and exception handlers since v1.21.0; formatting leaves the block as written |
| **Procedures, functions, packages, package bodies, triggers, types** | ✅ Full | 🔧 Syntax | — | `CREATE [OR REPLACE] PROCEDURE/FUNCTION/PACKAGE BODY` is a `UtilityStatement` whose `Body` holds the parsed declarations and statements since v1.21.0; `PACKAGE` and `TYPE [BODY]` are accepted as verbatim text. `CREATE TRIGGER` parses to `CreateTriggerStatement` with its PL/SQL body parsed, and `ALTER PACKAGE/PROCEDURE/FUNCTION/TRIGGER/TYPE ... COMPILE` to `AlterCompileStatement`. See [Verbatim procedural code](#verbatim-procedural-code) |
| **Dual table** | ✅ Full | ✅ Full | 100% | Standard table reference |
| **Bind variables** (`:1`, `:name`) | ✅ Full | ✅ Full | 90% | Positional and named binds tokenized as placeholders (dialect-gated). In Oracle mode `:` followed by a digit or identifier is always a bind, so array slices such as `arr[1:2]` and `arr[1:n]` do not parse (`expected ], got PLACEHOLDER`); Oracle has no array slices, and `arr[:2]` still parses |
| **Analytic functions** | ✅ Full | ⚠️ Partial | 60% | Subset via window functions |
| **SQL/JSON clauses** | ✅ Full | ✅ Full | — | `JSON_QUERY(.. RETURNING t WITH [CONDITIONAL] ARRAY WRAPPER)`, `JSON_VALUE(.. RETURNING t .. ON EMPTY/ERROR)`, `JSON_ARRAYAGG/JSON_OBJECTAGG(.. RETURNING t)`, `JSON_SERIALIZE(.. PRETTY)`, `JSON_TRANSFORM(doc, SET .., REMOVE ..)` and `expr IS [NOT] JSON [STRICT\|LAX] [WITH\|WITHOUT UNIQUE KEYS]` |
| **Object access, AT LOCAL, TREAT** | ✅ Full | ✅ Full | — | `value(p).name`, `XMLAGG(..).getclobval()`, `ts AT LOCAL`, `TREAT(x AS [REF] type)` |

### SQLite-Specific Features

| Feature | Support Level | GoSQLX Parser | Test Coverage | Notes |
|---------|---------------|---------------|---------------|-------|
| **PRAGMA** | ✅ Full | ✅ Full | 90% | Bare, arg, and assignment forms fully parsed; signed numbers and quoted arguments kept |
| **ATTACH/DETACH** | ✅ Full | 🔧 Syntax | 10% | Parsed as verbatim text (`UtilityStatement`); no semantic analysis |
| **VACUUM / REINDEX / ANALYZE** | ✅ Full | 🔧 Syntax | — | Parsed as verbatim text (`UtilityStatement`) |
| **CREATE VIRTUAL TABLE** (FTS5, rtree) | ✅ Full | 🔧 Syntax | — | `CREATE VIRTUAL TABLE t USING fts5(...)` is accepted as verbatim text; the module arguments are not analysed |
| **Triggers** | ✅ Full | ✅ Full | — | `CREATE TRIGGER ... BEGIN ... END` parses to `ast.CreateTriggerStatement` since v1.19.0, with the statements of its body parsed; `DROP TRIGGER` is accepted as verbatim text |
| **RETURNING, UPSERT, `UPDATE ... FROM`, `->`/`->>`, STRICT, generated columns** | ✅ Full | ✅ Full | — | Parse under `--dialect sqlite` |
| **Type affinity** | ✅ Full | ⚠️ Partial | 30% | Flexible typing |
| **WITHOUT ROWID** | ✅ Full | ✅ Full | 85% | CREATE TABLE option fully supported |
| **Simplified syntax** | ✅ Full | ✅ Full | 85% | SQLite variations |

### Statement syntax

These forms are available in v1.17.0. Each example was parsed with
`gosqlx.ParseWithDialect` and formatted with `gosqlx.FormatWithDialect` in the
named dialect.

| Syntax | Dialects | GoSQLX Parser | Notes |
|--------|----------|---------------|-------|
| **Multi-table UPDATE** | MySQL, MariaDB | ✅ Full | `UPDATE a JOIN b ON a.id = b.id SET a.x = b.x`; joins and extra targets live in `UpdateStatement.Extras` |
| **Multi-table DELETE** | MySQL, MariaDB | ✅ Full | `DELETE a, b FROM a JOIN b ON a.id = b.id WHERE ...`; `DeleteStatement.Extras` |
| **UPDATE / DELETE TOP** | SQL Server | ✅ Full | `UPDATE TOP (10) t SET ...`, `DELETE TOP (5) FROM t ...` |
| **OUTPUT clause** | SQL Server | ✅ Full | `UPDATE ... OUTPUT inserted.id WHERE ...`, `DELETE ... OUTPUT deleted.id` |
| **GO [n] batch separator** | SQL Server | ✅ Full | Kept as `ast.BatchSeparator` with its optional `RepeatCount`; repeated batches are not expanded. `SQL()` and `FormatAST` keep GO on its own line. Statement counts reported by the CLI, the MCP server and the C binding exclude GO, but `AST.Statements` contains a `BatchSeparator` node for each GO. A `GO` line inside a statement is an error. Transpiling a GO script to another dialect returns an error |
| **RETURNING ... INTO** | Oracle | ✅ Full | `UPDATE t SET x = 1 WHERE id = 2 RETURNING x INTO :v` |
| **ARRAY JOIN / LIMIT BY** | ClickHouse | ✅ Full | `SELECT a FROM t ARRAY JOIN arr AS x LIMIT 1 BY a`. Parsed since earlier releases; AST walkers (`ast.Inspect`, `Walk`, security scanner, linter, table extraction) now reach `ARRAY JOIN` |
| **Administrative statements** | PostgreSQL, MySQL, SQL Server, Oracle, Snowflake, Redshift | ⚠️ Checked text | Statements such as `ALTER SUBSCRIPTION`, `ALTER ENDPOINT`, `ALTER DISKGROUP` and `CREATE FAILOVER GROUP` are checked against the vendor's grammar and kept as text (`UtilityStatement`) |
| **MERGE with a VALUES source** | PostgreSQL, SQL Server | ✅ Full | `MERGE INTO t USING (VALUES (1, 'a')) AS s (id, val) ON ...`; the source's column alias list is kept when rendering |
| **CREATE TABLE ... CLONE ... AT** | Snowflake | ✅ Full | `CREATE TABLE t2 CLONE t1 AT (TIMESTAMP => ...)`; walkers now reach the clone clause |
| **CREATE / ALTER / DROP SEQUENCE** | PostgreSQL, Oracle, Snowflake | ⚠️ Partial | Parsed and kept as statement text (`UtilityStatement`); `AST.SQL()` no longer drops them. MariaDB has a typed `CreateSequenceStatement` (see MariaDB-Specific Features) |
| **EXPLAIN** | PostgreSQL, MySQL, SQLite | ✅ Full | `ExplainStatement` now retains the explained statement as an AST (`EXPLAIN ANALYZE ...`, SQLite `EXPLAIN QUERY PLAN ...`) |
| **SQL\*Plus `/` line** | Oracle | ✅ Full | A line holding only `/` ends a statement in the parser and in `SplitStatements`; `/` with other SQL on the line is still division. Known gap: formatting drops the `/` lines |
| **`<=>` operator** | MySQL, MariaDB, PostgreSQL, ClickHouse | ✅ Full | Null-safe equality (MySQL family, ClickHouse) and pgvector distance (PostgreSQL). Accepted only in these dialects and rejected in the others; v1.16.0 accepted `<=>` in no dialect |
| **`<->` operator** | PostgreSQL and the default (no dialect) parser | ✅ Full | pgvector distance operator in every clause position (`WHERE a <-> b`, `ORDER BY`, select list, `GROUP BY`). The generic dialect rejects it, consistent with "parse standard SQL only" |
| **`==` operator** | SQLite, ClickHouse | ✅ Full | Accepted only in these dialects and rejected in the others; v1.16.0 accepted `==` in no dialect |
| **`SELECT TOP n`** | SQL Server, Snowflake, Redshift, ClickHouse | ✅ Full | `TOP n [PERCENT] [WITH TIES]` for SQL Server (and Snowflake as before). Redshift and ClickHouse take no `PERCENT` (`TOP 5 PERCENT a` is a column named `PERCENT` in ClickHouse); `WITH TIES` is read for SQL Server, Snowflake and ClickHouse but not Redshift |
| **`ILIKE`** | PostgreSQL, Snowflake, Redshift, ClickHouse, DuckDB | ✅ Full | Rejected in the dialects without it (MySQL, BigQuery, generic, ...) |
| **`QUALIFY`** | Snowflake, BigQuery, ClickHouse, Redshift, DuckDB | ✅ Full | ClickHouse reads `FROM t qualify` as the clause, like the engine; an alias needs `AS`. Redshift [needs a table alias](https://docs.aws.amazon.com/redshift/latest/dg/r_QUALIFY_clause.html) when `QUALIFY` directly follows `FROM` |
| **`CONNECT BY` / `START WITH`** (Snowflake) | Snowflake | ✅ Full | After `FROM` and `WHERE`; no `NOCYCLE`, `CONNECT_BY_ISLEAF`, `CONNECT_BY_ISCYCLE` or `ORDER SIBLINGS BY`. Oracle and MariaDB queries without those translate to Snowflake and Redshift |
| **`CREATE VECTOR INDEX`** | BigQuery, SQL Server, Oracle | ✅ Full | Each with its own options; MariaDB has `VECTOR INDEX (v)` inside `CREATE TABLE` |
| **SQL/JSON constructors** | PostgreSQL, Oracle, SQL Server | ✅ Full | `JSON_OBJECT` and `JSON_ARRAY` with `NULL \| ABSENT ON NULL`; `RETURNING` and `WITH UNIQUE KEYS` for PostgreSQL and Oracle |
| **Masking and row access policies** | Snowflake, Redshift | ✅ Full | Snowflake `WITH MASKING POLICY`, `ROW ACCESS POLICY` and `TAG` on tables, views and columns; Redshift `CREATE`, `ATTACH` and `DETACH` of `RLS` and `MASKING` policies |
| **`GROUP BY ALL`** | Snowflake, BigQuery, ClickHouse, Oracle, Redshift, DuckDB | ✅ Full | [Redshift](https://docs.aws.amazon.com/redshift/latest/dg/r_GROUP_BY_clause.html) takes no `WITH ROLLUP` after it |
| **`SELECT * EXCLUDE`** (Redshift) | Redshift | ✅ Full | [`SELECT * EXCLUDE col, ...`](https://docs.aws.amazon.com/redshift/latest/dg/r_EXCLUDE_list.html), with or without parentheses; `RENAME` and `REPLACE` are not Redshift |
| **`CONNECT BY` / `START WITH`** (Redshift) | Redshift | ✅ Full | Before `GROUP BY`, as [documented](https://docs.aws.amazon.com/redshift/latest/dg/r_CONNECT_BY_clause.html); no `NOCYCLE`, `SYS_CONNECT_BY_PATH`, `CONNECT_BY_ISLEAF`/`ISCYCLE`, or `PRIOR`/`CONNECT_BY_ROOT` in the select list |
| **`APPROXIMATE COUNT(DISTINCT x)`** | Redshift | ✅ Full | [COUNT](https://docs.aws.amazon.com/redshift/latest/dg/r_COUNT.html); transpiling it to another dialect is refused |
| **JSONPath `@?`** | PostgreSQL | ✅ Full | `data @? '$.a'`; elsewhere `?` is a placeholder |
| **pgvector `<#>`, network `<<=` / `>>=`, `!~~` / `!~~*`** | PostgreSQL | ✅ Full | Negative inner product, "contained within or equals" / "contains or equals", and `NOT LIKE` / `NOT ILIKE` operators |
| **`^=`** | Oracle | ✅ Full | Oracle's spelling of `!=`; format writes `!=` |
| **`!<` and `!>`** | SQL Server | ✅ Full | "Not less than" and "not greater than"; format writes `>=` and `<=` |
| **`nq'[..]'`, `:"quoted bind"`** | Oracle | ✅ Full | National alternative-quote literal and quoted bind names. A `:"x"` that touches the name before it (`src:"a b"`) is path access, not a bind |
| **`N'..'`, `X'..'`, `B'..'`** | generic, and the dialects that already took them | ✅ Full | National, hexadecimal and bit-string literals; the generic dialect now accepts them and keeps the prefix when formatting |
| **`#` operator** | generic, PostgreSQL | ✅ Full | Written back by format; MySQL and MariaDB read `#` as a line comment |
| **MySQL charset introducers** | MySQL, MariaDB | ✅ Full | `_binary 'x'`, `_utf8mb4 'x' COLLATE utf8mb4_bin`, and before hex and bit literals (`_binary 0x41`, `_latin1 X'41'`, `_binary b'1'`), with or without a space after the introducer. Adjacent strings after an introducer join into one literal (`_binary 'a' 'b'`). The name must be a real character set (`_col 'x'` is not one); `N'..'` and numbers take no introducer |
| **Quoted and dotted user variables** | MySQL, MariaDB | ✅ Full | `@`my var``, `@'name'`, `@"name"` and `@a.b`; an account name such as `'app'@'localhost'` is not a variable |

#### Comments by dialect

| Rule | Dialects |
|------|----------|
| `--` starts a line comment only before whitespace, a control character or the end of the input | MySQL, MariaDB (`10--5` is `10 - -5`; `--comment` is an error there, as in the engines). Every other dialect: `--` always starts a comment |
| `#` starts a line comment | MySQL, MariaDB |
| Block comments nest (`/* a /* b */ c */`) | PostgreSQL, SQL Server. Other dialects end the comment at the first `*/` |
| `/*! .. */`, `/*!NNNNN .. */`, `/*M!NNNNN .. */` (MariaDB) are executable comments: their content is SQL | MySQL, MariaDB. `parse`, `validate` and `analyze` read the content; `format`, `fingerprint`, `lint`, `transform` and `highlight` keep the comment as written. A version is exactly five or six digits and is compared with fixed reference versions (MySQL 9.9, MariaDB 12.9), so `/*!99999 .. */` is skipped like an ordinary comment |
| How `format` keeps executable comments | a statement that holds one anywhere (`SELECT /*!40001 SQL_NO_CACHE */ ...`, `/*!50001 CREATE ALGORITHM=UNDEFINED */ ... VIEW ...`, `CREATE TABLE ... /*!50100 PARTITION BY ... */`) is written exactly as in the source; the statements around it are formatted. MySQL and MariaDB only |

Related grammar checks: outside SQL Server, a utility statement
(`SET`, `USE`, `GRANT`, `COPY`, `CALL`, ...) followed on the next line by
another statement without `;` is an error (E2002); transaction statements are
checked against each dialect's grammar (`BEGIN banana` is rejected); a SQL
Server `BEGIN ... END` or `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH`
block with a missing or unmatched `END` is an error.

### Verbatim procedural code

Some statements are accepted as verbatim text (a `UtilityStatement` or a
procedural leaf) instead of being parsed into an AST:

| Dialect | Statements kept as verbatim text |
|---------|----------------------------------|
| MySQL, MariaDB | `ALTER/DROP EVENT`, `HANDLER`, `XA`, JavaScript routines, MariaDB `CREATE PACKAGE [BODY]`, and body statements the parser does not model |
| BigQuery | `BEGIN ... END` blocks, `IF`, `LOOP`, `WHILE`, `REPEAT`, `FOR`, `CASE` statements, `DECLARE`, `RAISE`, `RETURN` |
| SQL Server | `ALTER TRIGGER`, cursor operations, `GOTO`, labels, and statements of a procedure, function, trigger or block that the parser does not model |
| Oracle | `CREATE PACKAGE` (specification), `CREATE TYPE [BODY]`, `AS LANGUAGE` call specifications, body statements and declarations the parser does not model (`GOTO`, `PIPE ROW`, `SUBTYPE`, ...), `WITH FUNCTION` / `WITH PROCEDURE` declarations before a query (the query is parsed) |
| SQLite | `ATTACH`, `DETACH`, `VACUUM`, `REINDEX`, `ANALYZE`, `CREATE VIRTUAL TABLE` |
| PostgreSQL | `CREATE EVENT TRIGGER`, functions and `DO` blocks in languages other than `sql` and `plpgsql`, and body statements the parser does not model |

What this means in practice:

- The statement is delimited correctly and survives `format` and `SQL()` unchanged,
  but nothing inside it is parsed. The parsed bodies of PL/SQL, PL/pgSQL, MySQL and
  MariaDB routines (`UtilityStatement.Body`) are for analysis: the text is still what is
  written back. By design, `format` keeps such a body's source
  layout: typed statements get the canonical layout, opaque text is never re-flowed.
- `gosqlx validate` exits 0 and reports how many statements were accepted but not
  fully checked, with their line numbers, instead of a plain "Valid SQL".
  Of the statements that are not procedural code (`HANDLER`, `XA`, `ATTACH`, `SET`,
  `SHOW`, `LOAD DATA`, `CREATE ROLE`, ...) only those that match none of the forms
  GoSQLX knows for the dialect are reported.
  `validate --strict` exits 1 for such input. JSON output adds
  `unchecked_statements`, SARIF adds a note-level result, and the MCP
  `validate_sql` tool and the WASM `validate` function report the same count.
- A syntax error inside a verbatim body is not detected.

## SQL Standards Compliance

### SQL-92 (Entry Level)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **Basic data types** | ✅ Full | 100% | CHAR, VARCHAR, INTEGER, etc. |
| **Basic predicates** | ✅ Full | 100% | =, <>, <, >, <=, >= |
| **Basic expressions** | ✅ Full | 100% | Arithmetic, string operations |
| **Subqueries** | ✅ Full | 100% | WHERE and HAVING subqueries |
| **Aggregate functions** | ✅ Full | 100% | COUNT, SUM, AVG, MIN, MAX |
| **Joins** | ✅ Full | 95% | Inner and outer joins |
| **UNION** | ✅ Full | 100% | Set operations |

### SQL-99 (Core Features)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **Regular expressions** | ⚠️ Partial | 60% | SIMILAR TO operator |
| **Array types** | ⚠️ Partial | 40% | Limited array support |
| **Common Table Expressions** | ✅ Full | 100% | WITH clause |
| **Window functions** | ✅ Full | 95% | OVER clause |
| **CASE expressions** | ✅ Full | 100% | Simple and searched CASE |
| **Recursive queries** | ✅ Full | 100% | Recursive CTEs |

### SQL-2003 (XML Features)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **Window functions** | ✅ Full | 100% | Enhanced window support |
| **MERGE statement** | ✅ Full | 80% | UPSERT operations |
| **Object identifiers** | ✅ Full | 90% | Standardized identifiers |
| **XML data type** | 🔧 Syntax | 30% | Basic syntax recognition |
| **XML functions** | ❌ Not Supported | 0% | XMLQuery, XMLTable, etc. |

### SQL-2006 (Enhancement)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **Enhanced window functions** | ✅ Full | 95% | Additional frame options |
| **More built-in functions** | ⚠️ Partial | 70% | Subset of new functions |
| **IMPORT/EXPORT** | ❌ Not Applicable | 0% | Not relevant for parser |

### SQL-2008 (Enhancements)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **INSTEAD OF triggers** | 🔧 Syntax | 50% | Syntax recognition only |
| **Enhanced MERGE** | ✅ Full | 80% | Extended MERGE capabilities |
| **TRUNCATE statement** | ✅ Full | 95% | Full TRUNCATE support with CASCADE |
| **FETCH FIRST/NEXT** | ✅ Full | 95% | Standard row limiting (F861/F862) |

### SQL-2011 (Temporal Data)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **Temporal tables** | 🔧 Syntax | 30% | FOR SYSTEM_TIME syntax |
| **Window function enhancements** | ⚠️ Partial | 60% | Some new functions |

### SQL-2016 (JSON Support)

| Feature Category | Support Level | Test Coverage | Notes |
|------------------|---------------|---------------|-------|
| **JSON data type** | 🔧 Syntax | 40% | Type recognition |
| **JSON functions** | ⚠️ Partial | 20% | Limited function support |
| **Row pattern recognition** | ✅ Full | — | `MATCH_RECOGNIZE` for Snowflake, Oracle and BigQuery |

## PostgreSQL Extension Summary

GoSQLX provides comprehensive PostgreSQL-specific feature support, making it one of the most PostgreSQL-compatible SQL parsers available.

### Complete PostgreSQL Feature Set

| Feature Category | Features Included | Support Level | Use Cases |
|------------------|-------------------|---------------|-----------|
| **JSON/JSONB** | All 10 operators (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?|`, `?&`, `#-`) | ✅ Full | Modern web apps, document stores, API backends |
| **LATERAL Joins** | LEFT LATERAL, INNER LATERAL, CROSS LATERAL | ✅ Full | Correlated subqueries, row-level computations |
| **DISTINCT ON** | SELECT DISTINCT ON with ORDER BY | ✅ Full | Deduplication, first/last row selection |
| **FILTER Clause** | Conditional aggregation on all aggregates | ✅ Full | Multi-condition analytics in single query |
| **Aggregate ORDER BY** | Ordering within aggregate functions | ✅ Full | String concatenation, array aggregation |
| **RETURNING** | INSERT/UPDATE/DELETE RETURNING | ✅ Full | Audit trails, single-trip operations |

### JSON/JSONB Operator Examples

```sql
-- Extract field as JSON (->)
SELECT data->'user' FROM events;

-- Extract field as text (->>)
SELECT data->>'email' FROM users;

-- Extract nested path as JSON (#>)
SELECT data#>'{user,address,city}' FROM profiles;

-- Extract nested path as text (#>>)
SELECT data#>>'{user,name}' FROM profiles;

-- Contains (@>)
SELECT * FROM products WHERE attributes @> '{"color": "red"}';

-- Contained by (<@)
SELECT * FROM users WHERE tags <@ '["admin", "user"]';

-- Key exists (?)
SELECT * FROM profiles WHERE data ? 'email';

-- Any key exists (?|)
SELECT * FROM users WHERE profile ?| array['phone', 'mobile'];

-- All keys exist (?&)
SELECT * FROM users WHERE profile ?& array['name', 'email'];

-- Delete path (#-)
SELECT data #- '{user,temp}' FROM cache;
```

### LATERAL JOIN Examples

```sql
-- Correlated subquery in FROM clause
SELECT u.name, recent.order_date
FROM users u,
LATERAL (
    SELECT order_date FROM orders
    WHERE user_id = u.id
    ORDER BY order_date DESC
    LIMIT 3
) recent;

-- LEFT LATERAL JOIN
SELECT u.name, stats.total
FROM users u
LEFT JOIN LATERAL (
    SELECT SUM(amount) as total
    FROM transactions
    WHERE user_id = u.id
) stats ON true;
```

### DISTINCT ON Examples

```sql
-- Get first row per department
SELECT DISTINCT ON (dept_id) dept_id, name, salary
FROM employees
ORDER BY dept_id, salary DESC;

-- Latest status per user
SELECT DISTINCT ON (user_id) user_id, status, updated_at
FROM user_status_log
ORDER BY user_id, updated_at DESC;
```

### FILTER Clause Examples

```sql
-- Multi-condition aggregation
SELECT
    dept_id,
    COUNT(*) FILTER (WHERE status = 'active') AS active_count,
    COUNT(*) FILTER (WHERE status = 'inactive') AS inactive_count,
    SUM(salary) FILTER (WHERE bonus_eligible = true) AS bonus_pool
FROM employees
GROUP BY dept_id;
```

### RETURNING Clause Examples

```sql
-- INSERT with RETURNING
INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com')
RETURNING id, created_at;

-- UPDATE with RETURNING
UPDATE products
SET price = price * 1.1
WHERE category = 'Electronics'
RETURNING id, name, price;

-- DELETE with RETURNING
DELETE FROM sessions
WHERE expired_at < NOW()
RETURNING user_id, session_id;
```

## Dialect Mode Engine

GoSQLX provides a first-class dialect mode engine that threads the SQL dialect through the tokenizer and parser. This enables dialect-specific keyword recognition, syntax parsing, and validation.

### Supported Dialects

| Dialect | Dialect String | Keyword Set | Dialect-Specific Parsing | Status |
|---------|---------------|-------------|--------------------------|--------|
| **PostgreSQL** | `"postgresql"` | Full PG keywords | `::`, `ON CONFLICT`, `$$`, JSONB ops, LATERAL, DISTINCT ON | ✅ Default dialect |
| **MySQL** | `"mysql"` | MySQL keywords | SHOW, DESCRIBE, REPLACE INTO, ON DUPLICATE KEY, LIMIT n,m, GROUP_CONCAT, MATCH AGAINST, REGEXP, `\|\|` as logical OR; HANDLER and XA are verbatim text | ✅ Queries, DML and DDL; routine, trigger and event bodies are parsed (since v1.21.0) |
| **SQL Server** | `"sqlserver"` | T-SQL keywords | MERGE, bracket identifiers `[col]`, PIVOT/UNPIVOT | ✅ PIVOT/UNPIVOT (since v1.14.0); CROSS/OUTER APPLY and TRY/CATCH parse; `BEGIN ... END` and TRY/CATCH blocks and `CREATE TRIGGER` are typed, and so are `IF`, `WHILE`, `DECLARE`, `SET @v`, `PRINT` and `EXEC` (since v1.20.0) and procedures and functions (since v1.21.0) |
| **Oracle** | `"oracle"` | Oracle keywords | DUAL table, basic PL/SQL keywords, MINUS as EXCEPT, `:1`/`:name` binds, CONNECT BY / START WITH / PRIOR | ⚠️ Queries and DDL parse; PL/SQL bodies are parsed (since v1.21.0) |
| **SQLite** | `"sqlite"` | SQLite keywords | Flexible typing, PRAGMA, upsert, RETURNING, WITHOUT ROWID/STRICT; triggers are typed (`CreateTriggerStatement`); ATTACH, VACUUM and virtual tables are verbatim text | ⚠️ Core syntax parses; utility statements are verbatim text |
| **Snowflake** | `"snowflake"` | Snowflake keywords | MATCH_RECOGNIZE, @stage, SAMPLE, QUALIFY, VARIANT paths, time-travel, MINUS, LATERAL FLATTEN, TRY_CAST, IGNORE/RESPECT NULLS, LIKE ANY/ALL, typed `COPY INTO` and `CREATE TASK`, CREATE STAGE/STREAM/PIPE stubs | ✅ 87/87 on the project's QA corpus (project metric, not real-world coverage) |
| **ClickHouse** | `"clickhouse"` | ClickHouse keywords | PREWHERE, FINAL, GLOBAL IN/NOT IN, nested types, parametric aggregates, bare-bracket arrays, ORDER BY WITH FILL, CODEC, WITH TOTALS, LIMIT BY, ANY/ALL JOIN, SETTINGS, TTL, INSERT FORMAT, QUALIFY, `SELECT TOP n`, ILIKE, `<=>` | ✅ 83/83 on the project's QA corpus (project metric, not real-world coverage) |
| **DuckDB** | `"duckdb"` | DuckDB keywords and reserved words | FROM-first queries, `SELECT * EXCLUDE/REPLACE/RENAME`, `COLUMNS()`, `GROUP BY ALL`, `QUALIFY`, lists, structs, maps, lambdas and list comprehensions, `PIVOT`/`UNPIVOT`, `ASOF`/`SEMI`/`ANTI`/`POSITIONAL` joins, `USING SAMPLE`, `UNION BY NAME`, `INSERT BY NAME`, `MERGE`, macros | ✅ Queries, DML and tables; ⚠️ `COPY`, `ATTACH`, `INSTALL`, macros and similar statements are verbatim text; no translation yet; see [DuckDB](#duckdb) |
| **MariaDB** | `"mariadb"` | MariaDB keywords (superset of MySQL) | All MySQL features + SEQUENCE DDL, FOR SYSTEM_TIME, FOR PORTION OF, WITH SYSTEM VERSIONING, PERIOD FOR; Oracle-style CONNECT BY is accepted although MariaDB servers lack it | ✅ Queries, DML and DDL; routine, trigger, event and block bodies are parsed (since v1.21.0); see [MariaDB-Specific Features](#mariadb-specific-features) |
| **BigQuery** | `"bigquery"` | Generic keywords + BigQuery grammar | Arrays and subscripts, `STRUCT`, `UNNEST ... WITH OFFSET`, `SAFE_CAST`, BigQuery string/comment/parameter lexing, composite field access `(expr).field`, table functions, QUALIFY, PIVOT/UNPIVOT, pipe syntax (`\|>`), MATCH_RECOGNIZE | ⚠️ Common Standard SQL forms parse; scripting statements are verbatim text |
| **Redshift** | `"redshift"` | Redshift keywords | ILIKE, `SELECT TOP n`, PIVOT/UNPIVOT, `QUALIFY`, `GROUP BY ALL`, `CONNECT BY`, `SELECT * EXCLUDE`, `APPROXIMATE COUNT(DISTINCT x)`, column `ENCODE` / `DISTKEY` / `SORTKEY` / `IDENTITY(seed, step)` / `COLLATE CASE_INSENSITIVE`, table `DISTSTYLE` / `DISTKEY` / `[COMPOUND \| INTERLEAVED] SORTKEY`, materialized view `AUTO REFRESH` / `BACKUP` / `DISTKEY` / `SORTKEY` | ⚠️ Keywords + basic parsing |
| **Generic** | `"generic"` | Standard SQL keywords | No dialect-specific syntax; table functions in FROM/JOIN (accepted by every dialect) and composite field access allowed | ✅ |

### Usage

```go
// API
ast, err := parser.ParseWithDialect("SHOW TABLES", "mysql")
err = parser.ValidateWithDialect("DESCRIBE users", "mysql")

// CLI
gosqlx validate --dialect mysql "SHOW TABLES"
gosqlx format --dialect mysql query.sql
```

### Known Gaps by Dialect

#### PostgreSQL (default, best supported)
- PL/pgSQL and `LANGUAGE sql` bodies are parsed since v1.21.0 (`UtilityStatement.Body`); a body statement the parser does not model, such as `COPY` or `COMMIT`, stays verbatim text
- Some advanced array operations limited
- Full-text search `tsvector`/`tsquery` syntax-only recognition
- `CREATE TABLE t (LIKE src [INCLUDING ...], col type, ...)`: `LIKE` items mix with column definitions in any order and keep their place (also Redshift)
- `xmlelement(name n, xmlattributes(...), ...)` and `xmlforest(...)`

#### MySQL
- Stored procedures, functions and `CREATE EVENT` are a `UtilityStatement` whose `Body` holds the parsed statements (since v1.21.0), and `CREATE TRIGGER` parses to `CreateTriggerStatement` with its body parsed. A body statement that cannot be parsed stays verbatim; `validate` reports it as "not fully checked" and `validate --strict` exits 1 (see [Verbatim procedural code](#verbatim-procedural-code))
- `HANDLER` and `XA` statements are accepted as verbatim text as well
- `ALTER [ALGORITHM = ..] [DEFINER = ..] [SQL SECURITY ..] VIEW` and `ALTER DEFINER = .. EVENT` (MySQL and MariaDB) are kept as verbatim text; `TIME_FORMAT(...)` parses as a plain call and transpiling it to another dialect is refused

#### SQL Server (T-SQL)
- PIVOT/UNPIVOT parsed (since v1.14.0)
- `IF`/`ELSE`, `WHILE`, `DECLARE`, `SET @v`, `PRINT`, `RETURN`, `THROW`, `RAISERROR`, `WAITFOR` and `EXEC` parse to typed nodes since v1.20.0, at top level and inside blocks; `BREAK` and `CONTINUE` do since v1.21.0. Cursor operations (`OPEN`, `FETCH`, `CLOSE`, `DEALLOCATE`), `GOTO` and labels stay `UtilityStatement` leaves
- `CREATE [OR ALTER]` and `ALTER` `PROCEDURE`, `PROC` and `FUNCTION` parse to `CreateRoutineStatement` since v1.21.0. A procedure or trigger body written without an enclosing `BEGIN ... END` runs to the end of the batch (`GO` or the end of the input), as on the server, so its `;` do not end the definition. A body that is one `BEGIN ... END` block ends with that block: SQL Server would also read what follows it, up to `GO`, as part of the body, but GoSQLX parses it as the next statement
- A statement inside a BEGIN ... END or TRY/CATCH block that cannot be parsed is kept as a `UtilityStatement` leaf, and a block that cannot be completed falls back to a top-level verbatim `UtilityStatement` (`Kind` `BEGIN`). `AST.HasOpaqueTSQL` reports only the leaves below a typed block; it does not report a top-level fallback, so check for a top-level `*ast.UtilityStatement` (or use `ast.UncheckedStatements`) to detect one
- Blocks nested to the parser's depth limit (100): blocks within the limit are typed, and the innermost block that reaches it (or holds a statement that reaches it) is kept verbatim and reported by `HasOpaqueTSQL`; nothing that parsed before is rejected
- `CROSS APPLY` / `OUTER APPLY` parse (derived tables, table-valued functions, `OPENJSON ... WITH`)
- `TRY ... CATCH` parses; `OPENROWSET` and `OPENQUERY` parse as table functions
- Temporal tables: `ALTER TABLE t ADD PERIOD FOR SYSTEM_TIME (s, e)` (alone or after the column definitions of one `ADD`) and `DROP PERIOD FOR SYSTEM_TIME`
- Procedures and functions are accepted as verbatim text and reported by `validate` as not fully checked; `CREATE TRIGGER` parses to `ast.CreateTriggerStatement` (since v1.19.0)
- The project-corpus pass rate (277/277) is a project metric, not a statement about real-world T-SQL

#### Oracle
- CONNECT BY / START WITH / PRIOR parsed (PRIOR is a prefix operator, since v1.16.0)
- PL/SQL is written back as it was, and its declarations, statements and exception handlers are parsed into `UtilityStatement.Body` (since v1.21.0): anonymous `BEGIN ... END;` and `DECLARE ... BEGIN ... END;` blocks, also labelled (`<<outer>> BEGIN ... END outer;`), `CREATE [OR REPLACE] PROCEDURE/FUNCTION/PACKAGE BODY/TRIGGER`. `CREATE PACKAGE` and `CREATE TYPE [BODY]` stay verbatim text. `WITH FUNCTION` / `WITH PROCEDURE` declarations before a query are kept verbatim while the query itself is parsed; `validate` reports them as not fully checked. Still unsupported: keeping the `/` terminator line when formatting
- DECODE and NVL are recognized as generic functions only
- The MODEL clause parses after WHERE / GROUP BY / HAVING / CONNECT BY and is kept as text (`ast.ModelClause`); transpiling it to another dialect is refused
- Column options: `ENCRYPT [USING '..'] [IDENTIFIED BY ..] ['..'] [[NO] SALT]`, `DEFAULT ON NULL [FOR INSERT ONLY | FOR INSERT AND UPDATE]`, `VISIBLE` / `INVISIBLE`, and a virtual column without a data type (`b AS (a * 2) [VIRTUAL]`)
- `XMLELEMENT` takes a bare, quoted or `NAME` element name, `EVALNAME expr` and `[NO]ENTITYESCAPING`; `XMLATTRIBUTES` items may be aliased without `AS`
- Table functions (`SELECT * FROM TABLE(f(1))`) parse

#### SQLite
- `ATTACH`/`DETACH`, `VACUUM`, `REINDEX`, `ANALYZE` and `CREATE VIRTUAL TABLE ... USING fts5/rtree(...)` are accepted as verbatim text (`UtilityStatement`); nothing inside them is analysed. `CREATE TRIGGER` parses to `CreateTriggerStatement` with its `BEGIN ... END` statements parsed
- `PRAGMA`, `INSERT OR REPLACE`, `REPLACE INTO`, upserts, `RETURNING`, `UPDATE ... FROM`, `STRICT` and `WITHOUT ROWID` tables, generated columns and `->`/`->>` are parsed

#### Snowflake
- Flows (`SHOW TABLES ->> SELECT * FROM $1`): one statement, `ast.FlowStatement`; `$1` is a step result, not a table, so table extraction leaves it out
- 87/87 of the project's Snowflake QA corpus pass (a project-corpus metric, not real-world coverage; the corpus was written alongside the parser)
- MATCH_RECOGNIZE (SQL:2016 R010), @stage references (`@stage/path`, `@db.schema.stage`, `@~`, `@%table`), SAMPLE/TABLESAMPLE, QUALIFY
- VARIANT colon-path expressions (`expr:field.sub[0]`)
- Time-travel: AT/BEFORE/CHANGES
- MINUS as EXCEPT synonym, LATERAL FLATTEN, named arguments (`name => expr`)
- TRY_CAST, IGNORE NULLS / RESPECT NULLS
- LIKE ANY/ALL and ILIKE ANY/ALL
- `COPY INTO` parses to `ast.CopyIntoStatement` and `CREATE TASK` to `ast.CreateTaskStatement` (since v1.19.0); CREATE STAGE/STREAM/PIPE are stubs (parsed but not semantically validated)
- USE [WAREHOUSE|DATABASE|SCHEMA|ROLE]
- Constraint characteristics [`[NOT] DEFERRABLE` and `INITIALLY`](https://docs.snowflake.com/en/sql-reference/constraints-properties) on key constraints
- `DESCRIBE` parses for every object kind, also with `TYPE = COLUMNS | STAGE` after a table
- COPY INTO / PUT / GET / LIST / REMOVE stubs

#### MariaDB
- Inherits the MySQL gaps: `HANDLER` and `XA` are accepted as verbatim text and reported by `validate` as not fully checked, and so are packages
- Sequences: common options parse; `ENGINE=`/`COMMENT` table options, `AS <type>`, `TEMPORARY` and `PREVIOUS VALUE FOR` do not (see [MariaDB-Specific Features](#mariadb-specific-features))
- `FOR SYSTEM_TIME` with an arithmetic expression or `TRANSACTION n`, and `FOR PORTION OF`, do not parse
- Blocks: `BEGIN NOT ATOMIC ... END`, and the `sql_mode=ORACLE` forms `BEGIN stmt; ... END`, `DECLARE ...; BEGIN ... END` and `CREATE TRIGGER ... FOR EACH ROW DECLARE ...; BEGIN ... END`, with `<<label>>` labels inside, are kept as one verbatim statement by the parser and the splitter. `BEGIN [WORK]` stays a transaction; `BEGIN TRANSACTION`, `BEGIN TRY` and a `DECLARE` without a block are errors, as on the server
- `IF`, `WHILE`, `LOOP`, `REPEAT`, `FOR` and `CASE` statements outside a stored program are kept as one verbatim statement, as MariaDB runs them; a label there is an error, as on the server
- In these blocks and compound statements each statement must start with a MariaDB statement word. The parser does not know the session's `sql_mode`, so the text is accepted when either `sql_mode=DEFAULT` or `sql_mode=ORACLE` accepts it: `WHILE ... DO`, `ELSEIF` and `lbl:` labels are default mode; `WHILE ... LOOP`, `ELSIF`, `NULL;`, `EXIT`, `<<lbl>>` labels and procedure calls (`p;`, `x := 1`) are `sql_mode=ORACLE`; mixing the two is an error, as on the server. Names are not resolved, so an unknown procedure or a `LEAVE` to a missing label is not reported
- `sql_mode=ORACLE` routines and packages (`CREATE FUNCTION f(a IN INT) RETURN INT AS|IS ...`, `CREATE PROCEDURE p(a IN OUT INT) AS|IS ...`, `CREATE PACKAGE [BODY] p AS|IS ... END`) and default-mode packages (`CREATE PACKAGE p FUNCTION f() RETURNS INT; END`) are one statement each. The `sql_mode=ORACLE` headers do not parse in default mode, so the two never overlap. A label before the top-level `BEGIN` is an error, as on the server
- `CONNECT BY` is accepted under the mariadb dialect although MariaDB servers do not implement it
- Spider storage engine syntax not parsed
- ColumnStore-specific syntax not supported

#### ClickHouse
- 83/83 QA corpus pass (100%). It closed the remaining QA gaps: `ARRAY JOIN` / `LEFT ARRAY JOIN`, scalar CTEs (`WITH <expr> AS <name>`), `CREATE MATERIALIZED VIEW` with `ENGINE`/`TO`, `CREATE TABLE ... AS <source> ENGINE = ...`, numeric `SAMPLE` arguments with `OFFSET`, and `LIMIT offset, count`
- PREWHERE clause for pre-filter optimization before primary key scan
- FINAL modifier on table references (forces MergeTree part merge)
- GLOBAL IN / GLOBAL NOT IN for distributed query execution
- ClickHouse data types: FixedString(N), LowCardinality(T), Nullable(T), Array(T), Map(K,V), DateTime64, IPv4, IPv6
- MergeTree engine family keywords: MERGETREE, REPLACINGMERGETREE, AGGREGATINGMERGETREE, SUMMINGMERGETREE, COLLAPSINGMERGETREE, VERSIONEDCOLLAPSINGMERGETREE
- Nested column types, parametric aggregates (`quantile(0.95)(duration)`)
- Bare-bracket array literals `[1,2,3]`, ORDER BY WITH FILL, CODEC(...)
- WITH TOTALS in GROUP BY, LIMIT BY clause, ANY/ALL JOIN strictness
- SETTINGS, TTL, INSERT FORMAT (JSONEachRow, CSV, etc.)
- `table`, `partition`, `tables`, `databases` as identifiers
- Table functions in FROM: `numbers(N)`, `remote(...)`, `file(...)`, `url(...)`, `merge(...)`, `s3(...)`, `values(...)`, etc.
- `FROM` before `SELECT`: `FROM t SELECT a WHERE a > 1`; format keeps the order, and transpiling writes `SELECT ... FROM`
- Column matchers after `*` and `t.*`: `LIKE 'pat'`, `ILIKE 'pat'`, `EXCEPT [STRICT] (cols)`, `EXCEPT ('regexp')`, `REPLACE [STRICT] (expr AS col)` and `APPLY f` / `APPLY(f)`; transpiling them to another dialect is refused
- `SETTINGS` and `FORMAT` on each part of a `UNION`, on a subquery and in a table function; `EXPLAIN` in `FROM`; pipe syntax (`FROM t |> WHERE a > 1`); JSON paths (`json.a[].b`, `json.^a`) (since v1.21.0)
- `ALTER TABLE` actions, projections with a parsed query, `ALTER ROLE` and `ALTER USER`, `CREATE WORKLOAD`, `CREATE RESOURCE`, `EXECUTE AS` and `PARALLEL WITH` parse to typed nodes (since v1.21.0)
- 30+ ClickHouse-specific keywords: TTL, CODEC, FORMAT, SETTINGS, DISTRIBUTED, etc.

#### DuckDB
- Checked against DuckDB 2.0: 2,894 of the 2,898 statements in its documentation that the engine itself accepts parse and format. The other four use `NEAREST n BY` joins, `JOIN BY (TYPE mark)` or a `COPY` inside `WITH`, which are not parsed
- Queries: `FROM t`, `FROM t SELECT a`, `TABLE t`, `SELECT x: 1`, trailing commas, `* EXCLUDE (a) REPLACE (b + 1 AS b) RENAME (c AS d)`, `* LIKE 'a%'`, `COLUMNS('re')`, `#1`, `GROUP BY ALL`, `ORDER BY ALL`, `QUALIFY`, `LIMIT 10%`, `USING SAMPLE`, `AT (VERSION => 3)`, `WITH RECURSIVE ... USING KEY`
- Joins: `ASOF`, `SEMI`, `ANTI`, `POSITIONAL`; `UNION [ALL] BY NAME`
- `PIVOT` and `UNPIVOT`, as statements and as clauses of a FROM item, typed as `ast.PivotStatement` and `ast.PivotClause`
- Expressions: `[1, 2]`, `{'a': 1}`, `MAP {'k': 1}`, slices with a step, `x -> x + 1` and `lambda x: x + 1`, `[x + 1 FOR x IN l IF x > 1]`, `s.upper()`, `//`, `**`, `GLOB`, `SIMILAR TO`, `^@`, `TRY_CAST`, `$name` and `?1` parameters. Operators bind as they do in DuckDB, where `->` is weaker than a comparison
- DML: `INSERT [OR REPLACE | OR IGNORE] ... BY NAME`, `ON CONFLICT`, `RETURNING`, `MERGE` with `USING (id)`, `UPDATE SET *` and `INSERT *`
- DDL: `STRUCT`, `MAP`, `UNION`, list and array types, generated columns, `CREATE TYPE`, sequences, indexes, views. `CREATE MACRO` and `CREATE SECRET` are kept as statement text
- `COPY`, `EXPORT`, `IMPORT`, `ATTACH`, `INSTALL`, `LOAD`, `PRAGMA`, `SUMMARIZE`, `DESCRIBE` and `SHOW` parse as verbatim statements
- `transpile` refuses DuckDB as a source or a target for any other dialect

#### BigQuery
- PIVOT / UNPIVOT (#854): aggregate aliases and multiple aggregates (`PIVOT (SUM(s) AS total, COUNT(*) AS n FOR q IN ('Q1' AS q1, 'Q2' q2))`), `UNPIVOT INCLUDE NULLS` / `EXCLUDE NULLS`, row-value aliases with or without `AS` (string or INT64), and multi-column UNPIVOT (`UNPIVOT ((a, b) FOR k IN ((c1, c2) AS 'x', (c3, c4) AS 'y'))`)
- PIVOT `IN` values must be literals or names; constant expressions such as `IN (1 + 1)` or `IN (DATE '2024-01-01')` are not parsed
- QUALIFY is accepted for Snowflake, BigQuery, ClickHouse (23.x+), Redshift and DuckDB and rejected for the other dialects
- QUALIFY, `UNNEST` in FROM and `(struct).field` access are capability-gated; BigQuery has no dedicated keyword set
- Quoted PIVOT aggregate aliases and UNPIVOT value-column names retain their source delimiters, including BigQuery backticks and Oracle double quotes
- Strings: `"..."` is a string literal, never a name (BigQuery quotes names with backticks), so `WHERE x = "abc"` compares `x` with the text `abc`. Raw strings (`r'a\d'`, `R"a\d"`), bytes strings (`b'abc'`), raw bytes (`rb'a\d'`, `br'a\d'`) and triple-quoted strings (`"""..."""`, `'''...'''`, which may span lines) are lexed, and `#` starts a line comment. A raw string is written back raw when its text allows, otherwise as an ordinary string with the same value; `b'..'` keeps its prefix. A quote inside an ordinary string is written `\'` (BigQuery reads a doubled `''` as two adjacent literals), also when transpiling to BigQuery. `UNNEST()` with no argument, `STRUCT<>(..)` and an `ARRAY<..>` type with two element types are rejected
- Arrays: `[1, 2, 3]`, `ARRAY<STRING>['a']`, `ARRAY(SELECT ...)`, and subscripts `arr[OFFSET(i)]`, `arr[ORDINAL(i)]`, `arr[SAFE_OFFSET(i)]`, `arr[SAFE_ORDINAL(i)]` (also on function results such as `APPROX_QUANTILES(x, 100)[OFFSET(95)]`, and followed by a field access or another subscript: `a[OFFSET(0)].f`, `a.b[OFFSET(0)].c[SAFE_OFFSET(1)]`)
- `STRUCT(1 AS a, 'x' AS b)` and the typed `STRUCT<a INT64, b STRING>(1, 'x')`; `ARRAY<..>` and `STRUCT<..>` types in `CAST` and `SAFE_CAST`
- `UNNEST(expr)` in FROM and joins with `[AS x] [WITH OFFSET [AS o]]`, and `x IN UNNEST(expr)` / `x NOT IN UNNEST(expr)`
- `SAFE_CAST(x AS type)`; typed literals `DATETIME '..'`, `NUMERIC '..'`, `BIGNUMERIC '..'`, `DECIMAL '..'`, `JSON '..'`; `?` positional and `@name` named query parameters
- `SELECT AS STRUCT` / `SELECT AS VALUE`; `IGNORE NULLS` / `RESPECT NULLS`, `HAVING MAX | MIN expr` and `LIMIT n` inside an aggregate call (`ARRAY_AGG(x IGNORE NULLS ORDER BY y LIMIT 10)`); dash-separated project and table names (`my-project.d.t`, written back as `` `my-project`.d.t ``) in FROM, DML targets and DDL object names, but not in `CALL`; `FOR SYSTEM_TIME AS OF expr`; `DELETE t WHERE ...` and `INSERT t ...` without FROM / INTO; `MERGE ... WHEN NOT MATCHED THEN INSERT ROW`; `MODEL name` and `TABLE name` arguments (`ML.PREDICT(MODEL m, TABLE t)`); `CAST(x AS type FORMAT 'fmt')`. Transpiling any of these to another dialect is refused
- Bytes literals: `\xhh`, `\Xhh` and `\ooo` in `b'..'` are bytes (`b'\xff'` is the byte 0xff, written back as `\xff`); in a string they name the character U+00hh (`'\xe9'` is `é`)
- Scripting: `DECLARE`, `SET`, `BEGIN ... [EXCEPTION WHEN ERROR THEN ...] END`, `IF ... ELSEIF ... ELSE ... END IF`, `LOOP`, `WHILE ... DO`, `REPEAT ... UNTIL ... END REPEAT`, `FOR x IN (query) DO ... END FOR`, `CASE ... END CASE`, labels (`lbl: LOOP ... END LOOP lbl`), `RETURN`, `RAISE USING MESSAGE = ...`, `BEGIN TRANSACTION` / `COMMIT` / `ROLLBACK`, `EXECUTE IMMEDIATE` and `CALL`. A block or compound statement is one statement kept as written (`validate` reports it as not fully checked), and `SplitStatements` agrees. Each statement inside must start with a GoogleSQL statement word, so PL/SQL (`NULL;`, `x := 1`) and T-SQL bodies are errors. `BREAK`, `LEAVE`, `CONTINUE`, `ITERATE` and a bare `RAISE` are errors outside a loop or handler. Transpiling any of them is refused
- DDL: `OPTIONS (name = value, ...)` on tables, columns, views and materialized views, `ALTER TABLE | VIEW | MATERIALIZED VIEW | SCHEMA ... SET OPTIONS (...)`, `PARTITION BY expression`, `CLUSTER BY a, b`, and `ARRAY<..>` / `STRUCT<..>` column types. Transpiling them is refused
- Pipe syntax: `FROM t |> WHERE a > 1 |> AGGREGATE COUNT(*) AS n GROUP BY b` parses to `ast.PipeQuery` wherever a query may stand, with every operator of [BigQuery's pipe syntax page](https://cloud.google.com/bigquery/docs/reference/standard-sql/pipe-syntax): `SELECT`, `EXTEND`, `SET`, `DROP`, `RENAME`, `AS`, `WHERE`, `AGGREGATE`, `DISTINCT`, joins, `CALL`, `ORDER BY`, `LIMIT`, set operations, `TABLESAMPLE`, `WITH`, `PIVOT`, `UNPIVOT`, `WINDOW` and `MATCH_RECOGNIZE`. Transpiling it to another dialect is refused. The operators that only open-source GoogleSQL has (`ASSERT`, `FORK`, `TEE`, `IF`, `DESCRIBE`, `LOG`, ...) are rejected
- Fields of any value: `STRUCT(1 AS a).a`, `f(x).b.c`, `f(x)[OFFSET(0)].a`, `CAST(x AS STRUCT<a INT64>).a` and `f(x).*`
- Set operations that match columns by name: `UNION ALL BY NAME [ON (a)]`, `CORRESPONDING`, and the `INNER`, `LEFT` and `FULL [OUTER]` prefixes. Transpiling them is refused, also from Snowflake (`UNION [ALL] BY NAME`)
- A comma after the last select item (`SELECT a, FROM t`), also for Snowflake and ClickHouse
- Not parsed: graph queries (`GRAPH_TABLE`, `GRAPH ... MATCH`), in any dialect
- Transpiling to another dialect turns `"..."` and raw strings into that dialect's string literal with the same text; a `b'..'` / `rb'..'` bytes literal is refused because no other dialect has the same type

Oracle also accepts aggregate aliases, multiple aggregates, `INCLUDE`/`EXCLUDE NULLS` and multi-column UNPIVOT; Snowflake accepts `INCLUDE`/`EXCLUDE NULLS`. SQL Server keeps the single-aggregate form without aliases or a NULLS modifier. Oracle's tuple row-value aliases (`(c1, c2) AS ('a', 'b')`) are not parsed.

## SQL Standards Compliance Summary

### Overall Compliance

| Standard | Compliance % | Status | Notes |
|----------|--------------|--------|-------|
| **SQL-92 Entry** | ~95% | ✅ Excellent | All core features supported |
| **SQL-92 Intermediate** | ~85% | ✅ Strong | Most features supported |
| **SQL-99 Core** | ~85% | ✅ Strong | Window functions, CTEs, recursive queries |
| **SQL:2003** | ~75% | ✅ Good | MERGE, FILTER, enhanced window functions |
| **SQL:2008** | ~65% | ✅ Good | TRUNCATE, FETCH FIRST/NEXT |
| **SQL:2011** | ~40% | ⚠️ Partial | Some temporal features, limited support |
| **SQL:2016** | ~50% | ⚠️ Partial | JSON support via PostgreSQL extensions |

### Feature Category Compliance

| Category | Features Supported | Total Features | Compliance % |
|----------|-------------------|----------------|--------------|
| **Basic DML** | 18/18 | 18 | 100% |
| **Advanced DML** | 12/15 | 15 | 80% |
| **DDL Operations** | 22/25 | 25 | 88% |
| **JOIN Operations** | 10/10 | 10 | 100% |
| **Subqueries** | 8/8 | 8 | 100% |
| **Aggregate Functions** | 10/13 | 13 | 77% |
| **Window Functions** | 15/16 | 16 | 94% |
| **CTEs** | 7/7 | 7 | 100% |
| **Set Operations** | 4/4 | 4 | 100% |
| **Expression Operators** | 9/9 | 9 | 100% |
| **PostgreSQL Extensions** | 20/25 | 25 | 80% |

### Dialect-Specific Compliance

| Database | Core Features | Extensions | Overall Rating | Notes |
|----------|---------------|------------|----------------|-------|
| **PostgreSQL** | 95% | 85% | ⭐⭐⭐⭐⭐ Excellent | Default dialect, best supported |
| **MySQL** | 95% | 85% | ⭐⭐⭐⭐⭐ Excellent | Full dialect parsing (since v1.8.0) |
| **SQL Server** | 85% | 65% | ⭐⭐⭐⭐ Very Good | Queries, MERGE, APPLY, PIVOT, typed blocks, TRY/CATCH, procedural statements, procedures and functions |
| **Oracle** | 80% | 60% | ⭐⭐⭐⭐ Good | Queries, CONNECT BY, MERGE, PL/SQL bodies |
| **SQLite** | 85% | 50% | ⭐⭐⭐⭐ Good | Core syntax; utility statements are verbatim text |
| **MariaDB** | 95% | n/a | ⭐⭐⭐⭐ Very Good | The extension share is not measured; MySQL superset + SEQUENCE DDL and temporal tables (partial); CONNECT BY is accepted but not a MariaDB feature |
| **Snowflake** | n/a | n/a | ⭐⭐⭐⭐ Good | 87/87 on the project's QA corpus; a project metric, not real-world coverage and not a core/extension percentage |
| **DuckDB** | n/a | n/a | ⭐⭐⭐⭐ Good | 2,894 of 2,898 statements from DuckDB's documentation; a project metric, not a core/extension percentage. No translation yet |
| **ClickHouse** | n/a | n/a | ⭐⭐⭐⭐ Good | 83/83 on the project's QA corpus; a project metric, not real-world coverage and not a core/extension percentage |

## Edge Case Support

### Unicode and International Support

| Feature | Support Level | Test Coverage |
|---------|---------------|---------------|
| **Unicode identifiers** | ✅ Full | 95% |
| **Unicode string literals** | ✅ Full | 100% |
| **Multi-byte characters** | ✅ Full | 90% |
| **Right-to-left text** | ✅ Full | 80% |
| **Emoji in comments** | ✅ Full | 70% |

### Extreme Query Patterns

| Feature | Support Level | Test Coverage |
|---------|---------------|---------------|
| **Very long queries (50K+ chars)** | ✅ Full | 80% |
| **Deeply nested subqueries (10+ levels)** | ✅ Full | 85% |
| **Large column lists (100+ columns)** | ✅ Full | 75% |
| **Complex WHERE clauses (50+ conditions)** | ✅ Full | 80% |
| **Large IN lists (1000+ values)** | ✅ Full | 70% |

### Error Recovery

| Scenario | Support Level | Test Coverage |
|----------|---------------|---------------|
| **Syntax errors with context** | ✅ Full | 95% |
| **Incomplete queries** | ✅ Full | 90% |
| **Invalid token sequences** | ✅ Full | 85% |
| **Unmatched parentheses** | ✅ Full | 100% |
| **Invalid string literals** | ✅ Full | 95% |

## Production Readiness Summary

### Ready for Production

**Core DML/DDL**:
- **Core SQL operations** (SELECT, INSERT, UPDATE, DELETE, TRUNCATE)
- **Standard joins and subqueries** (all types including LATERAL)
- **Window functions and CTEs** (including recursive and materialized hints)
- **MERGE statements** (SQL:2003 F312)
- **GROUPING SETS, ROLLUP, CUBE** (SQL-99 T431)
- **Materialized views**
- **Table partitioning**

**PostgreSQL Extensions** (since v1.6.0):
- **JSON/JSONB operators** - All 10 operators (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?|`, `?&`, `#-`)
- **LATERAL JOIN** - Full support with LEFT/INNER/CROSS variants
- **DISTINCT ON** - PostgreSQL-specific row selection
- **FILTER clause** - Conditional aggregation
- **Aggregate ORDER BY** - Ordering within aggregate functions
- **RETURNING clause** - INSERT/UPDATE/DELETE RETURNING

**Standards & Performance**:
- **FETCH FIRST/NEXT** - SQL-99 F861/F862 standard pagination
- **OFFSET-FETCH** - Standard row limiting
- **Multi-dialect basic syntax**
- **Unicode and international text**
- **High-performance scenarios** ([benchmarks](https://gosqlx.dev/benchmarks/))

### Suitable with Considerations

- **Advanced dialect-specific features** (verbatim text only: PL/SQL package specifications and type bodies, ATTACH/DETACH, virtual tables)
- **Complex XML operations** (syntax recognition only)
- **Dialect-specific functions** (DECODE, NVL, recognized as generic functions)
- **Newest SQL standard features (SQL-2011+)**
- **Very large query processing**

### Development Needed

- **Full XML function support**
- **Complete temporal table support**
- **Advanced array operations**

## Recommendations

### For Web Applications
- ✅ **Excellent support** for typical web app queries
- ✅ **High performance** for user authentication, content management
- ✅ **Multi-dialect compatibility** for different backends
- ✅ **PostgreSQL JSON/JSONB support** for modern document storage
- ✅ **RETURNING clause** for efficient single-trip operations

### For Analytics Platforms
- ✅ **Strong support** for complex analytical queries
- ✅ **Full CTE and window function support**
- ✅ **GROUPING SETS, ROLLUP, CUBE** for OLAP operations
- ✅ **FILTER clause** for conditional aggregation
- ⚠️ **Consider dialect-specific features** for advanced analytics

### For PostgreSQL Applications
- ✅ **Industry-leading PostgreSQL support**
- ✅ **Complete JSON/JSONB operator support** (10 operators)
- ✅ **LATERAL JOIN** for advanced correlated subqueries
- ✅ **DISTINCT ON** for PostgreSQL-specific deduplication
- ✅ **Aggregate ORDER BY** for string aggregation
- ✅ **Best-in-class PostgreSQL compatibility**

### For Database Tools
- ✅ **Comprehensive DDL support**
- ✅ **Excellent error handling and recovery**
- ✅ **Multi-dialect parsing capabilities**
- ✅ **SQL injection detection** built-in

### For Migration Tools
- ✅ **Strong cross-dialect compatibility**
- ✅ **Robust error handling**
- ✅ **PostgreSQL extension awareness**
- ⚠️ **Manual handling needed** for dialect-specific features (PIVOT, CONNECT BY)
