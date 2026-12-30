- `security.Scanner.ScanSQL` allocates less on long scripts: its lexer tokens are
  half as large (12 bytes, from 24). A 1 MB script scanned with an empty buffer
  pool allocates about 25% fewer bytes.
