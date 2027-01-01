- Formatting no longer puts quotes around a keyword used as a column after a quoted
  qualifier. `"Q".Key` became `"Q"."Key"`, which is another column where unquoted
  names change their letter case.
- Formatting Snowflake SQL keeps the space between a stage path that ends in a slash
  and its alias. `@stage/in/ s` became `@stage/in/s`, which is another path.
- Formatting ClickHouse SQL keeps `AS` before a table alias that ClickHouse reads as
  something else without it. `t AS "any" LEFT JOIN u` became `t any LEFT JOIN u`,
  which is an `ANY LEFT JOIN`. The same goes for `all`, `asof`, `semi`, `anti`,
  `global`, `local`, `paste`, `sample`, `format`, `parallel` and `similar`.
- ClickHouse function arguments named `distinct` or `all` are columns when a comma
  or a closing parenthesis follows, so `sum(distinct)` no longer becomes
  `sum(DISTINCT )`.
