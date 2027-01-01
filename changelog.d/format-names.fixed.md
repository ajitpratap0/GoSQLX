- Formatting keeps a bare keyword after a quoted qualifier or in the middle
  of a three-part name. Adding quotes to `Key` in `"Q".Key` selected another
  column where unquoted names change their letter case.
- Formatting Snowflake SQL keeps the space between a stage path ending in a
  slash and its alias, including before `MINUS`. Previously `@stage/in/ s`
  became `@stage/in/s`, which is another path.
- Formatting or translating to ClickHouse adds `AS` before ambiguous table
  aliases. For example, `t AS "any" LEFT JOIN u` became `t any LEFT JOIN u`,
  which is an `ANY LEFT JOIN`. The formatter keeps the quotes around `"any"`
  so the parser can read it back. Other affected aliases include `all`,
  `asof`, `semi`, `anti`, `global`, `local`, `paste`, `sample`, `format`,
  `parallel`, `similar`, and bare `settings` and `window`.
- ClickHouse function arguments named `distinct` or `all` are columns when a
  comma or a closing parenthesis follows. Formatting preserves these names
  in calls such as `sum(distinct)` and `trim(distinct)`. Lint rule L007
  leaves them alone.
- Scoped catalog validation handles calls with no arguments such as `count()`.
- PostgreSQL, Redshift and DuckDB line comments end at a lone carriage
  return. Formatting and splitting now keep the SQL that follows, including
  filters such as `WHERE customer_id = 17`.
- ClickHouse lint rule L007 preserves the case of column names before
  multiplication and the alias in `SELECT 1 AS materialized`.
