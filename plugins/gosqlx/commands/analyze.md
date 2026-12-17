---
description: Full GoSQLX analysis of a SQL string or .sql file (validity, metadata, security, lint, formatting)
argument-hint: "<SQL string | path/to/file.sql>"
allowed-tools: mcp__plugin_gosqlx_gosqlx__analyze_sql mcp__plugin_gosqlx_gosqlx__validate_sql Read Bash(gosqlx analyze:*) Bash(gosqlx validate:*)
---

Analyze this SQL with GoSQLX: $ARGUMENTS

If the argument is a path to an existing file, read it and use its contents as the SQL; otherwise treat the argument as SQL text. If it is empty, ask for the SQL.

Infer the dialect from the project or the SQL (or ask) and call the `analyze_sql` MCP tool with the SQL and `dialect`; T-SQL needs `sqlserver` (or `tsql`). A separate `validate_sql` call is not needed for the dialect. Then follow the `sql-analysis` skill to report: validity (with line/column for errors), what the statement does, security findings by severity, lint violations by rule, and a short prioritized fix list. If the MCP server is unavailable, fall back to `gosqlx validate --dialect <d>` and `gosqlx analyze --dialect <d> --all` via Bash. Do not modify any file.
