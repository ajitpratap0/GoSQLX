- Lint rule L017 (missing WHERE) skips the outermost-SELECT walk when every
  unbounded SELECT is a top-level statement, which removes three allocations
  from `gosqlx.Lint` on a plain `SELECT ... FROM t` and most of the extra
  allocations L017 gained in v1.19. Findings are unchanged.
- The parser reads a quoted string literal operand (`=` / `LIKE` / `->` /
  `||` operands, VALUES rows) before the prefix-operator, cast and keyword
  probes that cannot match it, so each such literal costs about 75 fewer
  instructions. Trees are unchanged.
- Formatting a statement kept as written (a utility statement laid out from
  its source tokens) re-tokenizes the rendering into the pooled tokenizer's
  scratch buffer and keeps only each token's type, text and offsets, which
  cuts `FormatWithDialect` B/op on the real-world corpus by 4-14% per
  dialect. Output is unchanged.
- Oracle formatting (`gosqlx.FormatWithDialect` and `formatter.Format` with
  the Oracle dialect) parses the tokens it already holds, with the source
  text for the SQL*Plus execute-line check, instead of tokenizing the input a
  second time: about 21% fewer instructions per statement on the Oracle
  real-world corpus. Output is unchanged.
- Restoring source spellings after formatting, when a word may differ,
  builds its word classes from the set it already holds instead of a map of
  upper-cased, cloned strings (52 allocations down to 1 on the SQL Server
  corpus), and a statement kept as written whose source is on one line is
  not re-tokenized for a line layout it cannot have. Output is unchanged.
