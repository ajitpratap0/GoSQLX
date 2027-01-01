- ClickHouse reads most of its own test statements now, as tree nodes that keep
  each word when the statement is formatted.
  - Queries: `SETTINGS` and `FORMAT` on each part of a `UNION`, on a subquery and
    in a table function, `EXPLAIN` in `FROM`, pipe syntax (`FROM t |> WHERE ...`),
    `ARRAY JOIN` between other joins, JSON paths (`json.a[].b`, `json.^a`), names
    that start with a digit, and calls such as `and(a, b)` and `array(1, 2)`.
  - Statements: `PARALLEL WITH`, projections with a parsed query, typed engine
    arguments, storage order with `ASC` and `DESC`, `{name:Identifier}` in DDL
    names, the `ALTER TABLE` actions, `ALTER ROLE` and `ALTER USER`,
    `CREATE WORKLOAD`, `CREATE RESOURCE` and `EXECUTE AS`.
- Syntax that several dialects share is read where the engine has it: an alias on
  a parenthesized join, nested joins with their `ON` clauses at the end, ODBC
  escapes in SQL Server (`{fn ...}`, `{oj ...}`), `PIVOT ... FOR (a, b)` in
  Oracle, a field after an array subscript (`a[1].b`), `LIKE(...)` and
  `ILIKE(...)` calls in Snowflake and SQLite, and `$1.elem` for a staged file.
- Words that a dialect does not reserve are accepted as names, such as `offset`
  in BigQuery, `all` in ClickHouse and `top` in Oracle.
- More administrative statements of PostgreSQL, MySQL, SQL Server, Oracle,
  Snowflake and Redshift are read and checked against the vendor's grammar, such
  as `ALTER SUBSCRIPTION`, `ALTER ENDPOINT`, `ALTER DISKGROUP`,
  `CREATE FAILOVER GROUP`, `DESCRIBE TABLE t TYPE = STAGE` and
  `REFRESH MATERIALIZED VIEW v CASCADE`.
- A form that the target has no equivalent for is refused by name when it is
  translated.
