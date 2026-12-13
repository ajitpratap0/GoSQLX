- `transpile` carries bind parameters to the target's binding form (#1043):
  `?` becomes `$1..$n` for PostgreSQL and Redshift and `:1..:n` for Oracle;
  SQLite `?NNN` becomes `$NNN`; PostgreSQL `$n` becomes `?` for MySQL,
  MariaDB, SQLite and BigQuery and `:n` for Oracle when each is used once in
  order (SQLite gets `?n` otherwise); SQLite and BigQuery named parameters
  become `:name` for Oracle and `@name` for BigQuery. Before, they were copied
  and the target either rejected them or bound different values.
- MySQL, MariaDB and SQLite `LIMIT ?, ?` (also as the output of a
  translation) is written back as `LIMIT offset, count` instead of
  `LIMIT ? OFFSET ?`, which bound the two values the other way round, also by
  `format`, same-dialect `transpile` and `transpile --to generic`. Translations whose output would bind
  the parameters in a different order than the source (`LIMIT $1 OFFSET $2`
  for Oracle) are refused.
