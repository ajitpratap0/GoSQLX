- Transpiling to BigQuery writes quoted names in backticks. They were written
  in double quotes, which BigQuery reads as string literals, so a filter such as
  `WHERE "id" = 1` compared text instead of the column.
