- Build structured errors and render their text with far fewer allocations.
  The `pkg/errors` builders (`UnexpectedTokenError`, `ExpectedTokenError`,
  `InvalidSyntaxError`, `WrapError`, the tokenizer builders and the rest) now
  allocate the `Error`, its source context and the help link once instead of
  copying the error for each `With*` step, and `(*Error).Error` writes its text
  into one pre-sized buffer without `fmt`. Error text, fields and help links are
  unchanged. On a failing parse, `gosqlx.Parse` of a mid-statement syntax error
  is about 20% faster with 44% fewer bytes and 55% fewer allocations, and a
  lexical error (an unterminated string) through `gosqlx.Validate` or
  `ParseWithDialect` is about 39% faster with 41% fewer bytes and 76% fewer
  allocations.
