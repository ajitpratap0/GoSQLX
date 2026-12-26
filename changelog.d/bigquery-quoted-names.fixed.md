- Transpiling to BigQuery writes quoted names in backticks. They were written
  in double quotes, which BigQuery reads as string literals, so a filter such as
  `WHERE "id" = 1` compared text instead of the column.
- Transpiling to BigQuery now fails with an `UnsupportedConstructError` for a
  quoted name that is empty or holds a dot, backtick, backslash or control
  character. This is a deliberate limit of GoSQLX, not a statement of what
  BigQuery can name: BigQuery may read a dot inside backticks as a path
  separator, and the other characters may need BigQuery escape sequences that
  GoSQLX does not write or read yet. Qualified names such as `"ds"."my table"`
  are not affected.
- Transpiling PostgreSQL `#>`, `#>>` and `#-` to BigQuery now fails with an
  `UnsupportedConstructError`. BigQuery reads `#` as the start of a comment, so
  the rest of the statement was lost.
