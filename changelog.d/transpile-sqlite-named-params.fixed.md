- `transpile` carries bind parameters to the target's binding form (#1043):
  `?` becomes `$1..$n` for PostgreSQL and Redshift and `:1..:n` for Oracle;
  SQLite `?NNN` becomes `$NNN`; PostgreSQL `$n` becomes `?` for MySQL,
  MariaDB, SQLite and BigQuery and `:n` for Oracle when each is used once in
  order (SQLite gets `?n` otherwise); SQLite and BigQuery named parameters
  become `:name` for Oracle and `@name` for BigQuery; Oracle `:1..:n`, each
  used once in order, become `$1..$n` for PostgreSQL and Redshift and `?`
  for MySQL, MariaDB, BigQuery and Snowflake. Snowflake gets `?`, or
  `:n` when the order changes or a parameter repeats. Before, they were
  copied and the target either rejected them or bound different values.
- The Snowflake dialect parses `?` and `:N` bind parameters (qmark and
  numeric binding) where an operand starts, and translates them to other
  targets. This includes `IS DISTINCT FROM ?`, `LIKE ? ESCAPE ?`,
  `SUBSTRING(x FROM :1 FOR :2)`, `POSITION('a' IN ?)`, `TRIM(BOTH ? FROM x)`
  and `FETCH NEXT ? ROWS`. `a ? b`, `first ? 'a'` (a column named `first`),
  `v:a` and `a[:2]` read as before.
- MySQL, MariaDB and SQLite `LIMIT ?, ?` (also as the output of a
  translation) is written back as `LIMIT offset, count` instead of
  `LIMIT ? OFFSET ?`, which bound the two values the other way round, also by
  `format`, same-dialect `transpile` and `transpile --to generic`. Translations whose output would bind
  the parameters in a different order than the source (`LIMIT $1 OFFSET $2`
  for Oracle) are refused.
