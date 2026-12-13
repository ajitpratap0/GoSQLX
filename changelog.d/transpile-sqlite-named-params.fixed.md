- Transpile now carries SQLite `$name` and `@name` parameters the same way as
  `:name` (#1043). For Oracle they become `:name`; for every other checked
  target (PostgreSQL, MySQL, MariaDB, SQL Server, ClickHouse, Snowflake) they
  are refused with `UnsupportedConstructError`, as `:name` is. Before, they were
  copied unchanged, so SQL Server, MySQL and MariaDB read `@name` as a variable.
