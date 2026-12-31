---
name: sql-dialects
description: Check whether SQL parses under a specific database dialect with GoSQLX (generic, PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery, Redshift, ClickHouse) and explain dialect-specific syntax problems. Use when the user asks if SQL is valid for a particular database, is porting SQL between databases, or gets a syntax error that may be dialect-related.
argument-hint: "[dialect] [SQL string or .sql file]"
allowed-tools: mcp__plugin_gosqlx_gosqlx__validate_sql Read Bash(gosqlx validate:*) Bash(gosqlx transpile:*)
---

# Dialect validation with GoSQLX

Input: `$ARGUMENTS` - usually a dialect name and SQL (string or `.sql` path). If no dialect is given, infer it from the project (driver imports, connection strings, migration tooling) or ask.

## MCP tool

Call `validate_sql` (`mcp__plugin_gosqlx_gosqlx__validate_sql`) with `sql` and `dialect`. Every MCP tool except `security_scan` takes the same optional `dialect` argument. The 12 dialects are:

`generic`, `postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`, `clickhouse`, `duckdb`

Names are case-insensitive, and these aliases are accepted: `postgres`, `pg` -> `postgresql`; `mssql`, `tsql`, `sql-server`, `sql_server` -> `sqlserver`; `plsql`, `pl/sql` -> `oracle`; `sqlite3` -> `sqlite`; `ch` -> `clickhouse`; `bq` -> `bigquery`; `ansi`, `standard` -> `generic`. Azure SQL is `sqlserver`. An unknown dialect comes back as a tool error (`isError`), not as `valid: false`.

The result is `{valid, error?, dialect?, statement_count, unchecked_statements{count, statements[]}}`. `unchecked_statements` lists procedural code (procedure bodies, `IF`/`WHILE`, PL/SQL blocks, ...) and statements in a form GoSQLX does not know, such as `LOAD DATA nonsense`, that it accepted as verbatim text without checking the syntax fully. When it is non-zero, say that those parts were not checked. Empty, comment-only and `;` input is valid with `statement_count` 0.

On the CLI, `gosqlx validate --list-dialects` prints every dialect name and alias:

```sh
gosqlx validate --dialect mariadb query.sql
gosqlx validate --list-dialects
```

## Steps

1. Validate with the requested dialect. If it fails, also validate with `generic` (or a neighbouring dialect) to tell a real syntax error apart from a dialect-specific construct.
2. Explain the error at its line/column and name the construct involved (for example backtick vs double-quote identifiers, `LIMIT` vs `TOP`/`FETCH FIRST`, `ILIKE`, `::` casts, `QUALIFY`, `ON DUPLICATE KEY UPDATE` vs `ON CONFLICT`).
3. Suggest an equivalent for the target dialect. Separate GoSQLX's verdict from your own knowledge of the database.
4. A pass means GoSQLX parses it; it does not prove the target database accepts every function or type. Say so when it matters.

For conversion, the CLI has `gosqlx transpile --from <d> --to <d>`, which accepts all 12 dialects and the aliases above, except that DuckDB is not translated yet. Constructs it has no rewrite rule for fail closed with an error that names the construct, instead of being copied into SQL the target would reject; report that error rather than hand-translating silently.
