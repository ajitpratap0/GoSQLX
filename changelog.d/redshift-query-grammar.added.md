- Parse the Redshift forms `QUALIFY`, `GROUP BY ALL`, `START WITH` / `CONNECT BY`,
  `SELECT * EXCLUDE ...` and `APPROXIMATE COUNT(DISTINCT x)`, so transpiling to
  Redshift no longer refuses them.
  - As Redshift requires, `QUALIFY` directly after a table name needs a table alias.
