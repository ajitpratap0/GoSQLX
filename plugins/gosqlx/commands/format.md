---
description: Format a SQL string or .sql file with GoSQLX
argument-hint: "<SQL string | path/to/file.sql>"
allowed-tools: mcp__plugin_gosqlx_gosqlx__format_sql mcp__plugin_gosqlx_gosqlx__validate_sql Read Bash(gosqlx format:*)
---

Format this SQL with GoSQLX: $ARGUMENTS

If the argument is a path to an existing file, read it and use its contents; otherwise treat the argument as SQL text. If it is empty, ask for the SQL.

Call the `format_sql` MCP tool with `uppercase_keywords` set to true (all keywords upper-case), and with `dialect` when the target database is known (`sqlserver` for T-SQL blocks; see the `sql-dialects` skill). The tool cannot lowercase keywords; if the input clearly uses lowercase keywords and the user wants to keep that style, use `gosqlx format --no-uppercase` (or `--uppercase=false`) via Bash instead. Show the result in a `sql` code block. For a file, ask before overwriting it. If formatting fails, run `validate_sql` and report the syntax error. If the MCP server is unavailable, use `gosqlx format` via Bash (it prints to stdout; do not pass `-i` unless the user asked to edit the file).
