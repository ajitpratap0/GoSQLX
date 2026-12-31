- Read the parameters that applications write in their SQL in every dialect: `?`,
  `:name`, `%s` and `%(name)s`. Turn it on with `--params` on `validate`, `format`,
  `lint`, `parse`, `analyze` and `watch`, or with `validate.params` in `.gosqlx.yml`.
  Formatting keeps every parameter as written, and `IN %s`, `VALUES %s`,
  `INTERVAL %s` and `DATE %s` are accepted.
  - In Go: `gosqlx.WithParameters()`, `gosqlx.LintWithOptions` and
    `FormatOptions.Parameters`, and `SetHostSyntax` on the tokenizer and the linter.
