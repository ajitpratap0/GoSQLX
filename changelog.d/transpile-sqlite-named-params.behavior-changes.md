- `transpile` now translates bind parameters and engine variables per target,
  or refuses them, instead of copying them (#1043). The full matrix is in
  `docs/CLI_GUIDE.md` (Bind parameters and engine variables). The refusals
  below apply only when translating to another dialect: transpiling to the
  same dialect, or from generic, is unchanged and keeps the SQL as written
  (`snowflake` to `snowflake` keeps `SELECT :01`, `SELECT ?, :1` and
  `SELECT :0`). For a generic target only `$0`, `?0` and `:0` are refused.
  Output that used to be produced and is now an error:
  - PostgreSQL and Redshift `$n` for SQL Server and ClickHouse, and for
    MySQL, MariaDB, Oracle and BigQuery when a parameter is used twice or out
    of order (`a = $2 AND b = $1`): those targets bind by position.
  - `$0`, SQLite `?0` and Snowflake `:0`, for every other target, generic and
    PostgreSQL to Redshift included ("PostgreSQL parameters start at $1").
  - SQLite `?`, `?NNN`, `:name`, `$name`, `@name` and `$1` for SQL Server and
    ClickHouse; named ones for PostgreSQL, Redshift, MySQL, MariaDB and
    Snowflake.
  - SQLite `$1..$n` out of order. SQLite numbers these named parameters by
    first use, so they are kept for PostgreSQL only when first used in the
    order 1..n, and become Oracle `:1..:n` only when also used once each
    (Oracle binds `:n` by position).
  - A Snowflake statement that mixes `?` and `:N`, and Snowflake `:N` with a
    leading zero (`:01`), which Snowflake does not document.
  - Oracle `:n` for PostgreSQL, Redshift, MySQL, MariaDB, BigQuery and
    Snowflake unless `:1..:n` are each used once, in order (then they become
    `$n`, `?` or `:n`). Oracle binds `:n` by name or by position depending on
    the driver, and only that form means the same either way. Oracle
    `:name` is still refused for these targets.
  - Two SQLite parameters that Oracle or BigQuery would merge (`:a` and `:A`,
    `:a` and `$a`), and a name Oracle rejects: a reserved word such as
    `:from` (ORA-01745), a name that does not start with a letter (`:_x`),
    or one longer than 128 bytes (ORA-00972). Names with non-ASCII letters
    (`:größe`) are carried as before. Also a name BigQuery rejects.
  - A statement that mixes positional and named parameters, or skips a
    parameter number (`?` with `?3` and no parameter 2).
  - Engine variables outside their family: MySQL and MariaDB `@v` and `@@v`
    (kept between MySQL and MariaDB), SQL Server `@v` and `@@ROWCOUNT`,
    BigQuery `@@v`, Snowflake `$v`, `$1` and `@stage`, ClickHouse `{v:T}`.
    PostgreSQL read MySQL `@v - 1` as the absolute value of `v - 1`.
  - A parameter in a parsed part the transpiler copies as written
    (`XMLTABLE`). Text inside string literals is not examined.
  Placeholders inside a procedure, function, trigger or block kept as written
  (Oracle `:NEW.col`, SQL Server `@p`) are left to the procedural-body rule.
  Each refusal is an `UnsupportedConstructError` at the parameter, raised by
  the rewrite stage.
- Parsing changes that come with this: the Snowflake dialect now accepts `?`
  and `:N` parameters, and the SQLite dialect reads a parameter the way
  SQLite does. `:1a`, `$1a` and `@1` are one parameter, and so are the
  Tcl-style forms `$a::b`, `$::a` and `$a(1)` (SQLite has no `::` cast). An
  `@name` now stops at the end of the name. `SELECT @group by x` used to be
  read as one parameter named `group by` and is now an error, as it is in
  SQLite. `SELECT @grouping sets` is also an error now, because `sets` is not
  accepted as a bare column alias (`SELECT 1 sets` was already an error).
