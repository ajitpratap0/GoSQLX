- Formatting ClickHouse SQL keeps the order of `LIKE`, `EXCEPT`, `REPLACE` and
  `APPLY` after `*`. The server applies them in the order written, so
  `* APPLY (sum) REPLACE (1 AS a)` returned other values after formatting, and
  `* EXCEPT ('a') EXCEPT ('b')` lost its first pattern. Disjoint lists still share one
  wildcard for column lineage and translation.
- A ClickHouse column named `check` is read as a column, not as a constraint, and
  keeps its lower case even with an inferred type.
- Formatting or translating to ClickHouse keeps quotes around `"inf"` and
  `"nan"`, which are numbers without them. Formatting also keeps quotes around
  names with letters outside ASCII, which the server rejects without them.
