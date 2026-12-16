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
