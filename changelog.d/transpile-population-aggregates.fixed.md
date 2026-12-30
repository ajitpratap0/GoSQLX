- `transpile` from MySQL or MariaDB to PostgreSQL or Redshift writes `STD(x)`
  and `STDDEV(x)` as `STDDEV_POP(x)`, and `VARIANCE(x)` as `VAR_POP(x)`. They
  were copied unchanged. PostgreSQL and Redshift read `STDDEV` and `VARIANCE`
  as the sample functions, so the query returned a different number without an
  error. Quoted and qualified names are not changed, and neither is a
  call with a space before the parenthesis, such as `STDDEV (x)`: that is a
  stored function unless the source runs with `IGNORE_SPACE`.
