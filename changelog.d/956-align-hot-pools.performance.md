- Allocate the tokenizer, parser and AST pools on their own 128-byte cache
  lines, so an unrelated change elsewhere in a binary can no longer shift them
  onto a line boundary and slow every Get/Put by a few percent (#956).
