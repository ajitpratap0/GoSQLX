- Formatting ClickHouse SQL keeps the order of `LIKE`, `EXCEPT`, `REPLACE` and
  `APPLY` after `*`. The server applies them in the order written, so
  `* APPLY (sum) REPLACE (1 AS a)` returned other values after formatting, and
  `* EXCEPT ('a') EXCEPT ('b')` lost its first pattern.
- A ClickHouse column named `check` is read as a column, not as a constraint, and
  keeps its lower case.
- Formatting ClickHouse SQL keeps the quotes of the names `"inf"` and `"nan"`,
  which are numbers without them, and of names with letters outside ASCII, which
  the server rejects without them.
