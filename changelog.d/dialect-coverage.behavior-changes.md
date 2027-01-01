- Translation refuses by name what it used to copy unchanged into a dialect that
  cannot run it or reads it differently: `COUNT(DISTINCT a, b)` to SQLite and
  Oracle, an index prefix length such as `email(10)` outside MySQL and MariaDB,
  `SELECT @a = 1`, `ONLY t`, column definition lists, `CONVERT(x USING cs)`, and
  an omitted schema (`db..t`) outside SQL Server, the `WHERE` and `DELETE WHERE`
  of an Oracle `MERGE` branch to BigQuery, Snowflake and Redshift, and a
  SQLite query that reads `a.id` beside `(a JOIN b ...) AS j`.
- SQL Server `SELECT total = SUM(x)` is an aliased column, not a comparison:
  column extraction and lineage report `total` as the output name, and
  translation writes `SUM(x) AS total`.
- Operators bind as the source database binds them. SQLite reads `1+2||3` as
  `1+(2||3)`, and Oracle reads `1||2-3` from left to right; the tree, the
  formatter and translation now agree with that.
- The keyword case option applies inside `JSON_TABLE ... COLUMNS`, `SHOW TABLES`,
  `TABLE t ORDER BY ...` and ClickHouse projections, and their clauses go on
  separate lines.
- A MySQL and MariaDB index prefix (`email(10)`) is no longer listed as a
  function, and DuckDB named arguments (`read_csv('f', header = true)`) are no
  longer listed as columns.
- PostgreSQL rejects SQL/JSON clauses that the server itself rejects, such as
  `JSON_VALUE(... WITH WRAPPER)`.
