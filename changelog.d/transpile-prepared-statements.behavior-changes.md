- `transpile` refuses SQL-level prepared statements for a target that writes
  them differently, instead of copying them (#1043). MySQL
  `PREPARE s FROM '...'` is refused for PostgreSQL, which reports a syntax
  error at `FROM`. PostgreSQL `PREPARE s AS ...`, `EXECUTE s (1)` and
  `DEALLOCATE s` are refused for MySQL (error 1064). Every `PREPARE`,
  `EXECUTE` and `DEALLOCATE` is refused for targets without these commands
  (SQL Server, Oracle, SQLite, Snowflake, ClickHouse, BigQuery).
  `EXECUTE s` and `DEALLOCATE PREPARE s` are still kept between MySQL and
  PostgreSQL. The error is an `UnsupportedConstructError` at the statement.
