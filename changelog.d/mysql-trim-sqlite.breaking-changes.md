- Transpiling MySQL or MariaDB `TRIM(... FROM ...)` to SQLite now returns an
  `UnsupportedConstructError` unless the trim string is the default space or one
  plain literal character, and the value is a string literal, `NULL`, or a
  column or parameter written as `CAST(value AS CHAR)`. Earlier releases
  returned output for forms such as `TRIM(BOTH ' ' FROM name)`. To migrate,
  write `TRIM(BOTH ' ' FROM CAST(name AS CHAR))` when the value is text, or
  rewrite the expression by hand.
