- `transpile` from MySQL or MariaDB to PostgreSQL, Redshift, BigQuery, Snowflake, Oracle, SQL Server or ClickHouse now returns an
  `*UnsupportedConstructError` for `STD`, `STDDEV` or `VARIANCE` with a quoted
  name or a space before the parenthesis, such as `STDDEV (x)`. MySQL reads such
  a call as the aggregate or as a stored function, depending on `IGNORE_SPACE`.
  Migration: write `STDDEV(x)` for the aggregate, or qualify a stored function
  with its database, `db.stddev(x)`.
