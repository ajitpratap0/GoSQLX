- Redshift reads `MINUS` as a set operator. It is a reserved word there, so it is no longer
  taken as an alias (`SELECT a FROM t MINUS SELECT a FROM u` was two statements), and
  `#name` is one table name instead of an operator and a name.
