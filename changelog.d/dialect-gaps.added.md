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
