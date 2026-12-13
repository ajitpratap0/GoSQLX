- `transpile` now translates bind parameters and engine variables per target,
  or refuses them, instead of copying them (#1043). The full matrix is in
  `docs/CLI_GUIDE.md` (Bind parameters and engine variables). Output that
  used to be produced and is now an error:
  - PostgreSQL and Redshift `$n` for SQL Server, ClickHouse and Snowflake, and
    for MySQL, MariaDB, Oracle and BigQuery when a parameter is used twice or
    out of order (`a = $2 AND b = $1`): those targets bind by position.
  - SQLite `?`, `?NNN`, `:name`, `$name`, `@name` and `$1` for SQL Server,
    ClickHouse and Snowflake; named ones for PostgreSQL, Redshift, MySQL and
    MariaDB. SQLite `$1..$n` are named parameters numbered by first use, so
    they are kept for PostgreSQL only when first used in the order 1..n.
  - Two SQLite parameters that Oracle or BigQuery would merge (`:a` and `:A`,
    `:a` and `$a`), and a name Oracle rejects (a reserved word such as
    `:from`, ORA-01745, or a leading `_`) or BigQuery rejects.
  - A statement that mixes positional and named parameters, or skips a
    parameter number (`?` with `?3` and no parameter 2).
  - Engine variables outside their family: MySQL and MariaDB `@v` and `@@v`
    (kept between MySQL and MariaDB), SQL Server `@v` and `@@ROWCOUNT`,
    BigQuery `@@v`, Snowflake `$v`, `$1` and `@stage`, ClickHouse `{v:T}`.
    PostgreSQL read MySQL `@v - 1` as the absolute value of `v - 1`.
  - A parameter in text the transpiler copies as written (a `PREPARE` body,
    `XMLTABLE`).
  Each refusal is an `UnsupportedConstructError` at the parameter, raised by
  the rewrite stage. Parsing is unchanged.
