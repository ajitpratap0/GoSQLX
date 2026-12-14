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
  - A Snowflake statement that mixes `?` and `:N`, and Snowflake `:N` with a
    leading zero (`:01`), which Snowflake does not document. SQLite `$1..$n` are named parameters numbered by first use, so
    they are kept for PostgreSQL only when first used in the order 1..n, and
    become Oracle `:1..:n` only when also used once each (Oracle binds `:n` by
    position).
  - Two SQLite parameters that Oracle or BigQuery would merge (`:a` and `:A`,
    `:a` and `$a`), and a name Oracle rejects (a reserved word such as
    `:from`, ORA-01745, or a leading `_`) or BigQuery rejects.
  - A statement that mixes positional and named parameters, or skips a
    parameter number (`?` with `?3` and no parameter 2).
  - Engine variables outside their family: MySQL and MariaDB `@v` and `@@v`
    (kept between MySQL and MariaDB), SQL Server `@v` and `@@ROWCOUNT`,
    BigQuery `@@v`, Snowflake `$v`, `$1` and `@stage`, ClickHouse `{v:T}`.
    PostgreSQL read MySQL `@v - 1` as the absolute value of `v - 1`.
  - A parameter in a parsed part the transpiler copies as written
    (`XMLTABLE`). Text inside string literals is not examined.
  - SQL-level prepared statements for a target that writes them differently.
    MySQL `PREPARE s FROM '...'` for PostgreSQL (which reports a syntax error
    at `FROM`), PostgreSQL `PREPARE s AS ...`, `EXECUTE s (1)` and
    `DEALLOCATE s` for MySQL (error 1064), and every `PREPARE`, `EXECUTE` and
    `DEALLOCATE` for targets without these commands (SQL Server, Oracle,
    SQLite, Snowflake, ClickHouse, BigQuery). `EXECUTE s` and
    `DEALLOCATE PREPARE s` are still kept between MySQL and PostgreSQL.
  - Procedures, functions, triggers and blocks of another procedural family
    for BigQuery and Redshift, which copied them. PostgreSQL and Redshift are
    one family, so a Redshift PL/pgSQL procedure is now kept for PostgreSQL.
  - PostgreSQL units that Redshift does not run, for Redshift: `DO` blocks,
    `CREATE FUNCTION` in any language but `sql` and `plpythonu` (PL/pgSQL
    included) or without an `AS $$...$$` body, `CREATE PROCEDURE` in any
    language but `plpgsql`, `CREATE TRIGGER`, `CREATE EVENT TRIGGER` and
    `CREATE TYPE`. PL/pgSQL procedures, SQL and `plpythonu` functions and
    `CALL` are still kept.
  - PostgreSQL functions and procedures that Redshift's grammar of the
    command rejects, for Redshift, with the reason in the message: a SQL
    function with named arguments, a function without `VOLATILE`, `STABLE`
    or `IMMUTABLE` (none is added), with `RETURNS SETOF` or `RETURNS TABLE`,
    or with a body that is not one `SELECT` without `FROM`, `INTO`, `WHERE`,
    `GROUP BY`, `ORDER BY` or `LIMIT`; argument modes on a function and
    `VARIADIC` on a procedure; argument defaults; more than 32 arguments
    (32 input and 32 output for a procedure); `SET ... FROM CURRENT`; and
    clauses Redshift does not have (`STRICT`, `PARALLEL`, `COST`,
    `TRANSFORM`, `SECURITY` on a function, ...).
  - Redshift `plpythonu` functions, `CREATE EXTERNAL FUNCTION` and
    `CREATE LIBRARY` for PostgreSQL, which has none of them. Redshift
    procedures and SQL functions are still kept.
  - PostgreSQL `CREATE EVENT TRIGGER` and MySQL `CREATE EVENT` for targets of
    another procedural family, which copied them (MySQL events are kept for
    MariaDB).
  Placeholders inside a procedure, function, trigger or block kept as written
  (Oracle `:NEW.col`, SQL Server `@p`) are left to the procedural-body rule.
  Each refusal is an `UnsupportedConstructError` at the parameter, raised by
  the rewrite stage (prepared statements and procedural units at the
  statement). Parsing is unchanged, except that the Snowflake dialect now
  accepts `?` and `:N` parameters.
