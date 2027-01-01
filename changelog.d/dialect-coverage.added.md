- Every dialect reads more of its vendor's own syntax, as tree nodes that keep
  each word when the statement is formatted. A form the target has no equivalent
  for is refused by name when it is translated.
  - PostgreSQL: all built-in and schema-qualified operators (`~~*`, `&<`, `|>>`,
    `?-`, `OPERATOR(s.+)`, `ORDER BY a USING ~<~`), the SQL/JSON functions and
    `JSON_TABLE` with every clause, `INTERVAL` fields and precision, column
    definition lists, `CREATE TABLE ... PARTITION OF` with columns, index
    operator class options, `MERGE` from a join, `CREATE TABLE ... AS EXECUTE`,
    an alias on a parenthesized join, and an empty select list.
  - MySQL and MariaDB: `REPLACE`, `INSERT ... SET` and `UPDATE` index hints,
    `DELETE t.*`, `TABLE t ORDER BY ... INTO OUTFILE`, `COUNT(DISTINCT a, b)`,
    national and adjacent string literals, `CHAR(... USING ...)`, column
    attributes such as `BINARY`, `ASCII` and `STORAGE DISK`, and the remaining
    table, index and partition options.
  - SQL Server: graph tables and `SHORTEST_PATH`, `PREDICT`, `OPENROWSET(BULK
    ...) WITH (...)`, ODBC escapes (`{fn ...}`, `{d ...}`, `{oj ...}`), edge
    constraints, inline, columnstore, XML and spatial indexes, `DROP INDEX ...
    WITH`, `SELECT @a += 1`, a second `OUTPUT` clause, `COPY INTO` and
    `BEGIN CONVERSATION TIMER`.
  - Oracle: index storage, compression and partitioning clauses, `USING INDEX`,
    `ALTER TABLE ... MODIFY` without a type, partitions in `INSERT`, `UPDATE` and
    `DELETE`, the `WHERE` and `DELETE` branches of `MERGE`, interval
    conversions, annotations, and blockchain tables.
  - Snowflake: semantic views, staged files in `FROM`, `{*}` and `{t.*}`,
    `model!PREDICT(...)`, `IDENTIFIER(:f)(...)`, `CHANGES ... AT ... END`,
    `LIKE ALL (...) ESCAPE`, and the clauses of `SHOW TABLES`.
  - ClickHouse: `SETTINGS` and aliases anywhere an expression or query may
    stand, `EXPLAIN` in `FROM`, `APPLY`, `REPLACE` and `EXCEPT` chains, JSON
    paths (`json.a[].b`, `json.^a`), names that start with a digit,
    `PARALLEL WITH`, typed engine arguments, every `ALTER TABLE` action, roles,
    quotas, row policies, and workloads.
  - BigQuery: procedural statements (`DECLARE`, `BEGIN ... EXCEPTION`, `IF`,
    `LOOP`, `WHILE`, `REPEAT`, `FOR ... IN`, labels), `CREATE FUNCTION` and
    `CREATE PROCEDURE` with parsed bodies, and column and table options.
  - Redshift: `UNPIVOT` of a `SUPER` value in `FROM`, `CREATE MODEL`, `IAM_ROLE`
    grants, and `ALTER DISTSTYLE | SORTKEY | ENCODE`.
  - SQLite: `LIKE(...)` and `GLOB(...)` calls, `COLLATE` before an operator, and
    expressions as conflict targets.
  - DuckDB: `ORDER BY ALL` inside an aggregate and `CREATE VIEW ... WITH (...)`.
- Administrative statements of PostgreSQL, MySQL, SQL Server, Oracle, Snowflake
  and Redshift (`ALTER SUBSCRIPTION`, `ALTER ENDPOINT`, `ALTER DISKGROUP`,
  `CREATE FAILOVER GROUP` and about 150 more) are checked against the vendor's
  grammar.
- Words that a dialect does not reserve are accepted as names: `offset` and
  `values` in BigQuery, `all`, `interval` and `key` in ClickHouse, `start` and
  `window` as aliases in SQL Server.
