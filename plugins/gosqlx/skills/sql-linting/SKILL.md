---
name: sql-linting
description: Lint SQL with GoSQLX and explain its rules L001-L030 (whitespace, keyword case, comma placement, aliasing, plus safety, performance and naming rules), including which rules each entry point applies and which can be auto-fixed. Use when the user asks to lint SQL, enforce SQL style, explains a GoSQLX rule ID like L007 or L019, or sets up SQL linting in CI.
argument-hint: "[SQL string, .sql file, or rule ID like L016]"
allowed-tools: mcp__plugin_gosqlx_gosqlx__lint_sql Read Bash(gosqlx lint:*)
---

# SQL linting with GoSQLX

Input: `$ARGUMENTS` - SQL, a `.sql` file, or a rule ID to explain.

## Which rules run where

| Entry point | Rules applied |
|---|---|
| MCP `lint_sql` (`mcp__plugin_gosqlx_gosqlx__lint_sql`) | L001-L010 by default, L001-L030 with `"profile": "full"`. Keyword case expected UPPER, trailing commas, max line 100 |
| `gosqlx lint` CLI | L001-L010 by default, L001-L030 with `--profile full`. `--auto-fix` fixes L001, L002, L003, L007 and L010. After v1.20.0 also L006, L008, L021 (full profile) and L009 when `as: explicit` is set |
| `gosqlx.Lint()` Go library | All 30 rules, L001-L030 |
| WASM playground (gosqlx.dev/playground) | All 30 rules, L001-L030, so its `passed` can differ from the default CLI profile |

For L011-L030, pass `"profile": "full"` if the server advertises the `profile` parameter. Older servers may ignore it. In that case use `gosqlx lint --profile full` if supported by the installed CLI. When reporting an observation outside the rules that ran, distinguish it from a tool finding.

## Rules

| ID | Rule | Severity | Auto-fix |
|---|---|---|---|
| L001 | Trailing whitespace | Warning | Yes |
| L002 | Mixed indentation (tabs and spaces) | Error | Yes |
| L003 | Consecutive blank lines | Warning | Yes |
| L004 | Indentation depth (excessive nesting) | Warning | No |
| L005 | Long lines | Info | No |
| L006 | Column alignment in SELECT lists | Info | Yes |
| L007 | Keyword case consistency | Warning | Yes |
| L008 | Comma placement (trailing vs leading) | Info | Yes |
| L009 | Aliasing consistency | Warning | Missing `AS` only |
| L010 | Redundant whitespace | Info | Yes |
| L011 | DELETE without WHERE | Error | No |
| L012 | UPDATE without WHERE | Error | No |
| L013 | DROP without IF EXISTS | Warning | No |
| L014 | TRUNCATE TABLE | Warning | No |
| L015 | SELECT ... INTO OUTFILE / DUMPFILE | Error | No |
| L016 | SELECT * | Warning | No |
| L017 | Missing WHERE on full scan (no WHERE or LIMIT) | Warning | No |
| L018 | Leading wildcard LIKE (`'%x'`) | Warning | No |
| L019 | NOT IN with NULL risk (prefer NOT EXISTS) | Warning | No |
| L020 | Correlated subquery in SELECT list (N+1) | Warning | No |
| L021 | OR chain instead of IN | Warning | Numbers and strings |
| L022 | Function on indexed column in WHERE | Warning | No |
| L023 | Implicit cross join (comma joins) | Warning | No |
| L024 | Table alias required | Warning | No |
| L025 | Reserved keyword used as identifier | Warning | No |
| L026 | INSERT without explicit column list | Warning | No |
| L027 | UNION instead of UNION ALL | Warning | No |
| L028 | LIMIT without ORDER BY | Warning | No |
| L029 | Subquery that can be a JOIN | Warning | No |
| L030 | DISTINCT on many columns | Warning | No |

Full reference with examples: https://github.com/ajitpratap0/GoSQLX/blob/main/docs/LINTING_RULES.md

## Steps

1. Call `lint_sql` with `{"sql": "..."}`, adding `dialect` when the database is known (same names and aliases as `validate_sql`). The result has `passed`, `error_count`, `warning_count`, `info_count`, `violation_count` and `violations`; each violation has `rule`, `rule_name`, `severity`, `message`, `line`, `column` and `suggestion`. If `parse_error` is set, the SQL does not parse: report that syntax error, not "no violations".
2. Group violations by rule, show the offending line, and give the fix. For auto-fixable rules, mention `gosqlx lint --auto-fix`.
3. For a rule-ID question, explain the rule from the table above and show a before/after example.

## Exit codes and CI

`gosqlx lint` exits 1 on an error-severity violation (such as L002) or a syntax error. Warnings fail the run only with `--fail-on-warn`. Info rules (L005, L006, L008, L010) never fail it. The codes are the same for files, inline SQL and stdin, and `passed` in `lint_sql` mirrors them. Before v1.19.0 a file exited 1 on any violation, so CI jobs that should fail on warnings need `--fail-on-warn`. `gosqlx lint` also reads `validate.dialect` and, after v1.20.0, the lint settings `rules`, `ignore` and `default_severity` from `.gosqlx.yml`. After v1.20.0, `-- gosqlx:ignore L016` at the end of a line or on the line above silences that rule there; add one only when the user agrees the finding is intended.

## Fallback when the MCP tools are unavailable

```sh
gosqlx lint query.sql
gosqlx lint -r ./queries/            # recurse into a directory
gosqlx lint --auto-fix query.sql     # rewrites the file - only when asked
gosqlx lint --fail-on-warn query.sql # non-zero exit on warnings (CI)
gosqlx lint --max-length 120 query.sql
gosqlx lint --dialect sqlserver query.sql
```
