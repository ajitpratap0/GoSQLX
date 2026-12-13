- Transpile from SQLite: output that used to copy `$name` or `@name` unchanged
  is now refused for PostgreSQL, MySQL, MariaDB, SQL Server, ClickHouse and
  Snowflake, and becomes `:name` for Oracle (#1043). This includes `$1`, `$2`:
  SQLite numbers them by first use, not by their digits, so they are not
  PostgreSQL's positional `$1` and are refused for PostgreSQL as well. A
  statement that uses two SQLite parameters that would get the same Oracle
  name (`:a` and `$a`, or `$a` and `$A`) is refused, and so is a `$name` or
  `@name` whose name Oracle cannot bind (a reserved word such as `$select`,
  or `@_x`). Parsing is unchanged.
