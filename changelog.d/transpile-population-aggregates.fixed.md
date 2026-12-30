- `transpile` from MySQL or MariaDB writes `STD(x)` and `STDDEV(x)` as
  `STDDEV_POP(x)`, and `VARIANCE(x)` as `VAR_POP(x)`, for PostgreSQL, Redshift,
  BigQuery, Snowflake, Oracle and ClickHouse, and as `STDEVP(x)` and `VARP(x)`
  for SQL Server. They were copied unchanged. Except in SQL Server and
  ClickHouse, those engines read `STDDEV` and `VARIANCE` as the sample
  functions, so the query returned a different number without an error.
