- Transpiling to BigQuery now returns an `UnsupportedConstructError` for a
  quoted name that is empty or holds a dot, backtick, backslash or control
  character. This is a deliberate limit of GoSQLX, not a statement of what
  BigQuery can name: BigQuery may read a dot inside backticks as a path
  separator, and the other characters may need BigQuery escape sequences that
  GoSQLX does not write or read yet. Qualified names such as `"ds"."my table"`
  are not affected. To migrate, rename the column or write the BigQuery
  statement by hand.
- Transpiling PostgreSQL `#>`, `#>>` and `#-` to BigQuery now returns an
  `UnsupportedConstructError`. BigQuery reads `#` as the start of a comment, so
  the rest of the statement was lost. To migrate, rewrite the expression by hand
  with BigQuery's JSON functions.
