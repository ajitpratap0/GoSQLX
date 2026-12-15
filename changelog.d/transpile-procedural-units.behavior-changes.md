- `transpile` refuses procedural units that the target does not run, instead
  of copying them (#1043). The error is an `UnsupportedConstructError` at the
  statement. Output that used to be produced and is now an error:
  - Procedures, functions, triggers and blocks of another procedural family
    for BigQuery and Redshift. PostgreSQL and Redshift are one family, so a
    Redshift PL/pgSQL procedure is now kept for PostgreSQL.
  - PostgreSQL units that Redshift does not run, for Redshift: `DO` blocks,
    `CREATE FUNCTION` in any language but `sql` and `plpythonu` (PL/pgSQL
    included) or without an `AS $$...$$` body, `CREATE PROCEDURE` in any
    language but `plpgsql`, `CREATE TRIGGER`, `CREATE EVENT TRIGGER` and
    `CREATE TYPE`. PL/pgSQL procedures, SQL and `plpythonu` functions and
    `CALL` are still kept.
  - PostgreSQL functions and procedures that Redshift's grammar of the
    command rejects, for Redshift. The message gives the reason. For a
    function: named arguments on a SQL function, no `VOLATILE`, `STABLE` or
    `IMMUTABLE` (none is added), `RETURNS SETOF` or `RETURNS TABLE`, or a
    body that is not one `SELECT` without `FROM`, `INTO`, `WHERE`,
    `GROUP BY`, `ORDER BY` or `LIMIT`. For both: argument modes on a
    function and `VARIADIC` on a procedure, argument defaults, more than 32
    arguments (32 input and 32 output for a procedure), `SET ... FROM
    CURRENT`, and clauses Redshift does not have (`STRICT`, `PARALLEL`,
    `COST`, `TRANSFORM`, `SECURITY` on a function, ...).
  - Redshift `plpythonu` functions, `CREATE EXTERNAL FUNCTION` and
    `CREATE LIBRARY` for PostgreSQL, which has none of them. Redshift
    procedures and SQL functions are still kept.
  - PostgreSQL `CREATE EVENT TRIGGER` and MySQL `CREATE EVENT` for targets of
    another procedural family. MySQL events are kept for MariaDB.
