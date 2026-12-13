- Transpile from SQLite: output that used to copy `$name` or `@name` unchanged
  is now refused for PostgreSQL, MySQL, MariaDB, SQL Server, ClickHouse and
  Snowflake, and becomes `:name` for Oracle (#1043). A statement that uses two
  SQLite parameters that would get the same Oracle name (`:a` and `$a`, or `$a`
  and `$A`) is refused. Parsing is unchanged.
