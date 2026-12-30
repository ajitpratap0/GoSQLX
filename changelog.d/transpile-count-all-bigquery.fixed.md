- `transpile` translates PostgreSQL and Redshift `COUNT(ALL x)` to BigQuery as
  `COUNT(x)`. `ALL` is the default, and BigQuery's documented syntax does not
  have it.
