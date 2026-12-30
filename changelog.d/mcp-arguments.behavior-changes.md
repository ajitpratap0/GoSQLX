- `gosqlx-mcp` now has `--help` and `--version`, and exits with an error on any
  other argument except `--stdio`. It used to ignore unknown arguments and start
  the HTTP server, so a mistyped `--stdio` looked like a hang.
