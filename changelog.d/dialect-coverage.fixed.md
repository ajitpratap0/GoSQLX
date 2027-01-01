- ClickHouse names that need their quotes keep them when SQL is formatted: names
  with letters outside ASCII, which the server rejects without quotes, and
  `"inf"` and `"nan"`, which it reads as numbers without quotes.
