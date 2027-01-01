# GoSQLX CLI Guide


The GoSQLX Command Line Interface (CLI) provides high-performance SQL parsing, validation, formatting, and analysis capabilities directly from your terminal.

## Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Commands Reference](#commands-reference)
  - [validate](#gosqlx-validate---ultra-fast-sql-validation)
  - [format](#gosqlx-format---high-performance-sql-formatting)
  - [parse](#gosqlx-parse---ast-structure-inspection)
  - [analyze](#gosqlx-analyze---sql-analysis)
  - [lint](#gosqlx-lint---style-and-quality-checking)
  - [lsp](#gosqlx-lsp---language-server-protocol)
  - [highlight](#gosqlx-highlight---syntax-highlighting)
  - [transpile](#gosqlx-transpile---convert-sql-between-dialects)
  - [stats](#gosqlx-stats---object-pool-counters)
  - [watch](#gosqlx-watch---re-run-on-file-changes)
  - [config](#gosqlx-config---configuration-management)
  - [completion](#gosqlx-completion---shell-autocompletion)
- [Global Flags](#global-flags)
- [Application Parameters](#application-parameters)
- [Jinja and dbt Templates](#jinja-and-dbt-templates)
- [Dialect Names and Aliases](#dialect-names-and-aliases)
- [Configuration](#configuration)
- [Input Methods](#input-methods)
- [Output Formats](#output-formats)
- [Security & Validation](#security--validation)
- [CI/CD Integration](#cicd-integration)
- [Performance](#performance)
- [Examples & Use Cases](#examples--use-cases)
- [Troubleshooting](#troubleshooting)

---

## Installation

### Build from Source

```bash
git clone https://github.com/ajitpratap0/GoSQLX.git
cd GoSQLX
task build:cli  # or: go build -o gosqlx ./cmd/gosqlx
```

### Install via Go

```bash
go install github.com/ajitpratap0/GoSQLX/cmd/gosqlx@latest
```

### Download a Release

From v1.21.0, every [GitHub release](https://github.com/ajitpratap0/GoSQLX/releases)
has the `gosqlx` command ready to run, so you do not need Go:

| Platform | Archive |
|----------|---------|
| Linux | `gosqlx_<version>_linux_x86_64.tar.gz`, `gosqlx_<version>_linux_arm64.tar.gz` |
| macOS 13 or later | `gosqlx_<version>_darwin_x86_64.tar.gz` (Intel), `gosqlx_<version>_darwin_arm64.tar.gz` (Apple silicon) |
| Windows | `gosqlx_<version>_windows_x86_64.zip`, `gosqlx_<version>_windows_arm64.zip` |

On Linux, for example:

```bash
VERSION=1.21.0
BASE=https://github.com/ajitpratap0/GoSQLX/releases/download/v$VERSION
curl -fLO "$BASE/gosqlx_${VERSION}_linux_x86_64.tar.gz"
curl -fL "$BASE/checksums.txt" | sha256sum --check --ignore-missing
tar -xzf "gosqlx_${VERSION}_linux_x86_64.tar.gz" gosqlx
sudo install gosqlx /usr/local/bin/
```

On macOS, use `shasum -a 256 --check --ignore-missing` for the checksum. The
binaries are not signed by Apple: macOS blocks one that a browser downloaded
until you run `xattr -d com.apple.quarantine gosqlx`. Files fetched with `curl`
are not blocked.

The `gosqlx_tools_*` archives hold two small example programs, not the CLI.

### Install Globally (from project)

```bash
task install
```

### Verify Installation

```bash
gosqlx --version
gosqlx --help
```

---

## Quick Start

```bash
# Validate a SQL query
gosqlx validate "SELECT * FROM users WHERE active = true"

# Format a SQL file
gosqlx format query.sql

# Analyze SQL structure and security
gosqlx analyze "SELECT COUNT(*) FROM orders GROUP BY status"

# Lint SQL files for style issues
gosqlx lint query.sql

# Start LSP server for IDE integration
gosqlx lsp

# Generate configuration file
gosqlx config init
```

---

## Commands Reference

### `gosqlx validate` - Ultra-Fast SQL Validation

Validate SQL syntax for one or more files, a SQL string or stdin. Measured parse and validation numbers are on the [benchmarks page](https://gosqlx.dev/benchmarks/).

#### Syntax

```bash
gosqlx validate [file...] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dialect` | string | none | SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb) |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--jinja` | bool | false | Read [Jinja and dbt templates](#jinja-and-dbt-templates) and keep every construct as written |
| `-r, --recursive` | bool | false | Recursively process directories |
| `-p, --pattern` | string | `*.sql` | File pattern for recursive processing |
| `-q, --quiet` | bool | false | Quiet mode: print nothing, report the result through the exit code only |
| `--check` | bool | false | Alias for `--quiet` |
| `-s, --stats` | bool | false | Show performance statistics |
| `--strict` | bool | false | Exit 1 when a statement was accepted but not fully checked (see below) |
| `--output-format` | string | text | Output format (text, json, sarif) |
| `--output-file` | string | stdout | Output file path |
| `--list-dialects` | bool | false | Print all valid SQL dialects and exit |

#### Examples

```bash
# Validate single file
gosqlx validate query.sql

# Validate direct SQL string
gosqlx validate "SELECT * FROM users WHERE id = 1"

# Validate multiple files
gosqlx validate query1.sql query2.sql query3.sql

# Validate with glob pattern (must quote)
gosqlx validate "*.sql"
gosqlx validate "queries/*.sql"

# Validate the .sql files in a directory (not its subdirectories)
gosqlx validate ./queries/

# Recursively validate directory
gosqlx validate -r ./queries/

# Validate with custom dialect
gosqlx validate --dialect mysql query.sql

# Quiet mode (exit code only - useful for scripts)
gosqlx validate --quiet query.sql
if [ $? -eq 0 ]; then echo "Valid!"; fi

# Show performance statistics
gosqlx validate --stats ./queries/

# Fail when a statement was accepted but not fully checked
gosqlx validate --strict query.sql

# SARIF output for GitHub Code Scanning
gosqlx validate --output-format sarif --output-file results.sarif queries/

# JSON output for programmatic consumption
gosqlx validate --output-format json query.sql > results.json
```

#### Statements that are not fully checked

The statements of procedures, functions, triggers, events and procedural blocks are parsed
(T-SQL, PL/SQL, PL/pgSQL, MySQL and MariaDB). One that GoSQLX cannot parse is accepted as verbatim
text and reported at its own line. BigQuery `BEGIN...END` blocks, PL/SQL package specifications and type bodies,
routines in other languages and Oracle `WITH FUNCTION` / `WITH PROCEDURE` declarations
(reported at the `WITH` keyword; the query after them is checked) are accepted as a whole.
Syntax errors inside such text are not reported. `validate` keeps exit code 0 but says so:

```
✅ proc.sql: Valid SQL (1 statement(s) contain procedural code that was not fully checked: line 1)
```

JSON output adds `unchecked_statements` (`count` and `statements` with `file`,
`line`, `column`, `kind`), and SARIF adds a note-level result with rule
`sql-unchecked-procedural-code`. With `--strict` (or `validate.strict_mode`) such
input fails with exit code 1. Validate the bodies with your database engine.

Other statements that GoSQLX keeps as written (`LOAD DATA`, `UNLOAD`, `BULK INSERT`,
`EXPORT DATA`, `SET`, `SHOW`, `CREATE ROLE`, the less common `ALTER TABLE` actions, ...)
are compared with the forms of the dialect that GoSQLX knows. `LOAD DATA INFILE 'f' INTO
TABLE t` matches one and is plain "Valid SQL"; `LOAD DATA nonsense` matches none, so it is
reported in the same way, with the SARIF rule `sql-unchecked-statement`:

```
✅ load.sql: Valid SQL (1 statement(s) were not fully checked: line 1)
```

A statement reported like this can still be right: a newer or rarer option may be
missing from the list. The check covers the shape of the statement, not whether option
names and values exist: Snowflake `CREATE WAREHOUSE w FOO = 1` is not reported.

#### Pipeline/Stdin Examples

```bash
# Validate from stdin (auto-detect)
echo "SELECT * FROM users" | gosqlx validate

# Pipe file contents
cat query.sql | gosqlx validate

# Explicit stdin marker
gosqlx validate -

# Input redirection
gosqlx validate < query.sql

# Chain with other tools
cat query.sql | gosqlx validate && echo "Valid SQL"
```

#### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Valid SQL - no syntax errors |
| 1 | Invalid SQL - syntax errors detected |

`validate --quiet` (or `--check`) still exits 1 on validation failure, without
printing the failure to stdout or stderr.

Input with no statements (empty, whitespace only, only comments, or only `;`) is valid
for `validate`, `parse`, `analyze`, `lint` and `format`, and gets the same verdict inline
(including an empty argument such as `gosqlx validate ""`), from a file or from stdin
(including stdin with no bytes at all); `parse` prints an empty statement list, `analyze`
an empty report, and `format` and `highlight` of empty input print nothing.
`optimize` needs a statement and reports `no SQL statements found` for all of these inputs.
`transpile` of such input prints nothing and exits 0, as `gosqlx.Transpile` returns `""`.
Inline SQL uses the dialect from `validate.dialect` in `.gosqlx.yml` unless `--dialect` is given.
A file that fails as a whole is checked again statement by statement, so
scripts that use the T-SQL `GO` batch separator or the MySQL `DELIMITER`
directive validate, and a file over the tokenizer's 1,000,000 token limit
validates when every statement is under it. Results read from stdin are named
`<stdin>`. Stdin and inline SQL are read as written, so error positions count
leading blank lines and indentation in every command. `--quiet` prints nothing, not even errors.

```bash
printf 'SELECT 1\nGO\nSELECT 2\nGO\n' | gosqlx validate --dialect mssql
# ✅ <stdin>: Valid SQL   (exit code 0)
```

---

### `gosqlx format` - High-Performance SQL Formatting

Format SQL queries with consistent indentation and keyword style. Comments, optimizer hints and a leading byte order mark are kept.

#### Syntax

```bash
gosqlx format [file...] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-i, --in-place` | bool | false | Edit files in place (not supported with stdin) |
| `--dialect` | string | none | SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb); unknown names are rejected |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--jinja` | bool | false | Read [Jinja and dbt templates](#jinja-and-dbt-templates) and keep every construct as written |
| `--indent` | int | 2 | Indentation size in spaces (0-8) |
| `--uppercase` | bool | true | Uppercase SQL keywords |
| `--no-uppercase` | bool | false | Write all keywords, including keyword operators and built-in function keywords, in lower case (cannot be combined with `--uppercase`) |
| `--compact` | bool | false | Compact format (minimal whitespace) |
| `--check` | bool | false | Check if formatting is needed (CI mode) |
| `--max-line` | int | 0 | Break lines longer than this after a comma or before `AND` / `OR` (0-500, 0 = no limit) |

Dialect clauses stored verbatim inside `JSON_TABLE` and `XMLTABLE` retain their
source case, including their `COLUMNS` definitions, to preserve names and literals.

#### Long lines

With `--max-line N` (or `format.max_line_length`), a line longer than `N`
characters is broken at its outermost commas, or before every `AND` and `OR`
when it has no comma at that level. The parts that are still too long are broken
the same way inside their parentheses. For example, with `--max-line 30`:

```sql
SELECT id, name, email,
  created_at
FROM users
WHERE active = 1
  AND country IN ('DE', 'FR',
    'IT', 'ES')
```

A line with no such place, such as a long string, stays long. Procedure and
trigger bodies, T-SQL control flow and `--compact` output are not wrapped. Use
the same limit for `format` and `format --check`.

#### Comments, hints and keyword case

`gosqlx format` keeps comments.
A comment between statements stays between them, a trailing comment stays after
its statement, and a comment inside a statement stays next to the token it was
written against (a line comment that ends a line stays after the token before it,
any other comment goes in front of the token after it). If the renderer changed
that part of the statement so the comment cannot be matched, it goes on the line
above the statement. The layout rule is: what GoSQLX parses into typed statements
gets the canonical layout, and what it keeps as opaque text keeps its source layout.
Procedure, function, trigger and PL/SQL bodies that are kept as written are opaque
text, so they keep their source line breaks, indentation and every comment where it
was; the formatter never re-flows text it did not parse. SQL Server `BEGIN ... END`
and `BEGIN TRY ... END CATCH` blocks are typed, so they are written one statement
per line, indented. `--compact` keeps everything on one line. The last statement
gets no `;`, except:

- an Oracle PL/SQL unit (an anonymous `BEGIN`/`DECLARE` block, or `CREATE`
  `PROCEDURE`, `FUNCTION`, `PACKAGE [BODY]`, `TRIGGER` or `TYPE [BODY]`) with
  `--dialect oracle`: Oracle does not compile one without the `;` after its final
  `END`;
- a `MERGE` with `--dialect sqlserver`: SQL Server requires its `;` (error 10713).
  That includes an `IF`, `ELSE`, `WHILE` or procedure body that ends with a
  `MERGE` without `BEGIN ... END`;
- a `MERGE` that ends output holding more than one statement, in every dialect,
  `generic` included: such output is a script, scripts may run on SQL Server, and
  every engine with `MERGE` accepts the `;`. A single `MERGE` keeps the usual rule
  outside SQL Server, since Oracle drivers reject a `;` after a plain statement.

Both also keep their `;` before a `GO` line, and a PL/SQL unit before a `/` line.
A `MERGE` before an Oracle `/` line gets no `;`, which SQL*Plus would run twice.
Other dialects accept a routine or block without it and keep the usual rule. An optimizer hint
(`/*+ ... */`) directly after a statement's first keyword stays in place. A
statement that holds a MySQL/MariaDB executable comment (`/*!50001 ... */`,
`/*! ... */`, `/*M! ... */`) anywhere is written back exactly as in the source; the
other statements are formatted. Comments between such a statement and its `;`
stay with it, where they are. In a `DELIMITER` script, a delimiter inside a string,
quoted name or open comment is text. As in the `mysql` and `mariadb` clients, the
delimiter is matched before a comment opener that starts with it: with `DELIMITER /`
the `/` of `/*` ends the statement, so such input is refused. An executable comment that is a
statement of its own (`/*!40101 SET NAMES utf8 */;`) keeps its `;`, also in a `DELIMITER` script,
where a delimiter that starts with `/` is written after a space (`*/ //`) so the
`mysql` client does not read it inside the comment. This applies to `--dialect
mysql` and `mariadb` only; other dialects treat `/*! ... */` as an ordinary comment.
Input whose hints cannot be placed faithfully is refused with an error and left
unchanged, and before `-i` rewrites a file the command checks that the output holds
exactly the input's comments. A leading byte order mark is kept.

```bash
printf -- '-- top users\nselect id, /* pk */ email from users where id = 1; -- one user\nselect 2\n' | gosqlx format
```

Output:

```sql
-- top users
/* pk */
SELECT id, email
FROM users
WHERE id = 1; -- one user

SELECT 2
```

Formatting keeps the query's fingerprint: it changes layout and keyword case
only. Names, function names and other words that are not keywords keep their
source case, and source spellings are written back as written (`x::int`, MySQL
`LIMIT 5, 10`, a string alias `AS 'total'`, `DISTINCTROW`, adjacent string
literals). Statements the source separated without `;` (T-SQL scripts) stay
without one, since a `;` there can change how SQL Server reads the script.

`--no-uppercase` writes every keyword in lower case, including keyword operators
(`AND`, `IN`, `IS NULL`, `BETWEEN`, `CASE`, `DESC`), data types and built-in
function keywords. Identifiers, quoted names and literals keep their spelling:

```bash
echo "SELECT a FROM t WHERE b IS NULL AND c IN (1,2) ORDER BY CAST(a AS INTEGER) DESC" | gosqlx format --no-uppercase
```

Output:

```sql
select a
from t
where b is null and c in (1, 2)
order by cast(a as integer) desc
```

With `--dialect sqlserver`, the statement-count guard counts `GO` lines and
statements that end without `;`, and comments stay on their side of a `GO` line.

#### Quoting and string literals

`gosqlx format` never changes which name or value a statement refers to.

- A name the source delimited keeps its delimiters when dropping them would be
  invalid or would change the name: the words its engine reserves
  (`"window"`, `"returning"` in PostgreSQL, `[Open]`, `[File]` in SQL Server,
  `"DATE"`, `"SIZE"` in Oracle, `"isnull"` in SQLite) and names whose case
  matters. Other delimited names lose their quotes (`"name"` becomes `name`).
- A name written bare stays bare, so `SELECT 1 AS share` is not rewritten to
  `AS "share"` (a different, lower-case name in Snowflake; a string in MySQL and
  MariaDB).
- In MySQL, MariaDB, SQLite and BigQuery a double-quoted token standing alone in
  an expression (`WHERE name = "Bob"`) keeps its quotes, since the dialect may
  read it as a string.
- A BigQuery `` `project.dataset.table` `` is one token and is written back as one.
  A quoted part with a dot keeps its quotes next to other parts as well
  (`s."a.b"`) in column references, function calls and FROM tables. A name whose
  delimiters cannot be recorded (such a part in an INSERT, UPDATE, DELETE, DDL or
  CALL name, or a dot before the last eight of the name) is refused with an error
  and left unchanged; `validate` still accepts it.
- String literals keep their escapes as written (`'a\nb'` stays `'a\nb'`); in
  MySQL and MariaDB a literal written with a real line break keeps it. BigQuery
  writes an embedded quote as `\'` and writes the character that a `\uhhhh`,
  `\Uhhhhhhhh` or `\ooo` escape names, so its value does not change.

#### Examples

```bash
# Format to stdout
gosqlx format query.sql

# Format in-place (overwrites file)
gosqlx format -i query.sql

# Format multiple files in-place
gosqlx format -i query1.sql query2.sql

# Custom indentation (4 spaces)
gosqlx format --indent 4 query.sql

# Lower-case every keyword
gosqlx format --no-uppercase query.sql

# Compact format (minimal whitespace)
gosqlx format --compact query.sql

# Check if formatting is needed (CI mode)
gosqlx format --check query.sql
# Exit code 0: already formatted
# Exit code 1: needs formatting

# The same check works on stdin and inline SQL
cat query.sql | gosqlx format --check
gosqlx format --check "SELECT 1"

# Format all SQL files with glob
gosqlx format "*.sql"
gosqlx format "queries/*.sql"

# Save to specific file
gosqlx format -o formatted.sql query.sql

# Format with custom line length
gosqlx format --max-line 120 query.sql

# Format T-SQL scripts that use GO
gosqlx format --dialect mssql script.sql
```

#### Pipeline/Stdin Examples

```bash
# Format from stdin (auto-detect)
echo "SELECT * FROM users" | gosqlx format

# Pipe file contents
cat query.sql | gosqlx format

# Explicit stdin marker
gosqlx format -

# Input redirection
gosqlx format < query.sql

# Full pipeline with output redirection
cat query.sql | gosqlx format > formatted.sql

# Chain multiple commands
cat query.sql | gosqlx format | gosqlx validate
```

#### Exit Codes (--check mode)

| Code | Meaning |
|------|---------|
| 0 | Input is already formatted correctly (a missing or present final newline does not matter) |
| 1 | Input needs formatting |

---

### `gosqlx parse` - AST Structure Inspection

Parse SQL into Abstract Syntax Tree (AST) representation for analysis.

#### Syntax

```bash
gosqlx parse [file|query] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dialect` | string | none | SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb); unknown names are rejected |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--ast` | bool | false | Print the full AST after the statement summary |
| `--tokens` | bool | false | Show tokenization output |
| `--tree` | bool | false | Show tree visualization |

Use one of `--ast`, `--tokens` and `--tree` at a time.

#### Examples

```bash
# Parse file and list its statements
gosqlx parse query.sql

# Parse direct SQL string
gosqlx parse "SELECT * FROM users WHERE age > 18"

# Print the full AST as well
gosqlx parse --ast query.sql

# Get the full AST as JSON
gosqlx parse --ast -f json query.sql | jq '.results.ast.tree'

# Show tokenization output
gosqlx parse --tokens query.sql

# Show tree visualization
gosqlx parse --tree query.sql

# Parse to JSON format
gosqlx parse -f json query.sql > ast.json

# Parse to YAML format
gosqlx parse -f yaml query.sql

# Parse to table format
gosqlx parse -f table query.sql

# Combine with other tools: the first statement of the AST
gosqlx parse -f json query.sql | jq '.results.ast.statements[0]'

# Write the output to a file
gosqlx parse -f json -o ast.json query.sql
```

With `--dialect sqlserver`, `GO` lines appear in the statement list as
`BatchSeparator` entries but are not counted in the `Statements` total.

#### Pipeline/Stdin Examples

```bash
# Parse from stdin
echo "SELECT * FROM users" | gosqlx parse

# Pipe file contents
cat query.sql | gosqlx parse

# Explicit stdin marker
gosqlx parse -

# Input redirection
gosqlx parse < query.sql
```

#### Output Formats

- **json**: JSON output for programmatic consumption (`results.ast.statements[]`; `--ast` adds `results.ast.tree`)
- **yaml**: YAML output for human-readable structure (`--ast` adds `tree`)
- **table**, **tree**: the plain-text AST summary (same output); use `--tree` for the drawn tree

---

### `gosqlx analyze` - SQL Analysis

Analyze SQL queries for security vulnerabilities, performance issues, and complexity metrics.

#### Syntax

```bash
gosqlx analyze [file|query] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--dialect` | string | none | SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb); unknown names are rejected |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--security` | bool | false | Show only the security part |
| `--performance` | bool | false | Show only the performance part |
| `--complexity` | bool | false | Show only the complexity metrics |
| `--all` | bool | false | Show every part, whatever the configuration file says |

Without these flags the report has every part that `analyze.*` in the
configuration file leaves on, which by default is all three. `--security`,
`--performance` and `--complexity` can be combined, and `--security=false`
removes a part. The overall score, issue counts and recommendations cover only
the parts shown, and JSON and YAML leave out the scores of the others.

`analyze --security` runs both the AST scanner (`Scan`) and the full-input text
scanner (`ScanSQL`). It merges their findings and removes duplicate reports
with the same pattern, severity and description.

#### Examples

```bash
# Whole report
gosqlx analyze query.sql

# Analyze direct SQL string
gosqlx analyze "SELECT u.name, COUNT(o.id) FROM users u JOIN orders o ON u.id = o.user_id GROUP BY u.name"

# Only the security part
gosqlx analyze --security query.sql

# Only the performance part
gosqlx analyze --performance query.sql

# Only the complexity metrics
gosqlx analyze --complexity query.sql

# Whole report, whatever the configuration file says
gosqlx analyze --all query.sql

# Analyze with JSON output
gosqlx analyze -f json query.sql > analysis.json

# Analyze several files (analyze takes one file or query per run)
for f in query1.sql query2.sql; do gosqlx analyze --all "$f"; done
```

#### Pipeline/Stdin Examples

```bash
# Analyze from stdin
echo "SELECT * FROM users" | gosqlx analyze

# Pipe file contents
cat query.sql | gosqlx analyze

# Explicit stdin marker
gosqlx analyze -

# Input redirection
gosqlx analyze < query.sql
```

#### Analysis Capabilities

- **SQL Injection Detection**: Pattern scanning for common injection techniques
  - Tautology patterns (`'1'='1'`, `OR 1=1`)
  - UNION-based injection
  - Time-based blind injection (SLEEP, WAITFOR DELAY)
  - Comment bypass (`--`, `/**/`)
  - Stacked queries
  - Dangerous functions (xp_cmdshell, LOAD_FILE)

- **Performance Optimization**: Suggestions for query improvements
  - Missing indexes detection
  - Full table scan warnings
  - JOIN optimization opportunities
  - SELECT * recommendations

- **Complexity Metrics**: Query complexity scoring
  - Statement count
  - JOIN depth
  - Subquery nesting
  - Expression complexity

- **Best Practices**: Validation against SQL best practices
  - Multi-dialect compatibility checks
  - Code style recommendations

---

### `gosqlx lint` - Style and Quality Checking

By default, `gosqlx lint` runs ten style rules (L001-L010). Choose `--profile full` to include safety, performance and naming checks (L011-L030). Both profiles use the same exit policy and line length limit. The `rules`, `ignore` and `default_severity` settings of `.gosqlx.yml` change the rules that run, their severity and parameters, and the files to skip. A `-- gosqlx:ignore L016` comment silences one finding. See [Linting Rules](LINTING_RULES.md#configuration).

#### Syntax

```bash
gosqlx lint [file...] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-r, --recursive` | bool | false | Recursively process directories |
| `-p, --pattern` | string | `*.sql` | File pattern for recursive processing |
| `--dialect` | string | none | SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb); unknown names are rejected |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--jinja` | bool | false | Read [Jinja and dbt templates](#jinja-and-dbt-templates) and keep every construct as written |
| `--auto-fix` | bool | false | Automatically fix violations where possible |
| `--profile` | string | `core` | `core` (L001-L010) or `full` (L001-L030) |
| `--max-length` | int | 100 | Maximum line length for L005 rule; wins over `rules.L005.params.max_length` |
| `--fail-on-warn` | bool | false | Also exit 1 on warning-severity violations (info never fails the run) |
| `--security` | bool | false | Also run the SQL security scanner |

For files that parse successfully, `lint --security` merges findings from the
AST scanner (`Scan`) and the full-input text scanner (`ScanSQL`), removing
duplicates with the same pattern, severity and description. Security findings
cause a non-zero exit status. Known limit: with `-o file`, the file does not hold
the security findings. Redirect the output instead: `gosqlx lint --security query.sql > file`.

#### Core Lint Rules

| Rule | Name | Auto-Fix | Description |
|------|------|----------|-------------|
| L001 | Trailing Whitespace | Yes | Detects trailing whitespace at end of lines |
| L002 | Mixed Indentation | Yes | Detects mixed tabs and spaces |
| L003 | Consecutive Blank Lines | Yes | Detects multiple blank lines |
| L004 | Indentation Depth | No | Warns on excessive nesting (>4 levels) |
| L005 | Line Length | No | Warns on long lines |
| L006 | Column Alignment | Yes | Checks SELECT column alignment |
| L007 | Keyword Case | Yes | Enforces uppercase/lowercase keywords |
| L008 | Comma Placement | Yes | Trailing vs leading comma style |
| L009 | Aliasing Consistency | With `as: explicit` | Detects mixed table aliasing |
| L010 | Redundant Whitespace | Yes | Finds multiple consecutive spaces |

See [Linting Rules](LINTING_RULES.md) for complete rule documentation.

#### Examples

```bash
# Lint single file
gosqlx lint query.sql

# Run all 30 rules
gosqlx lint --profile full query.sql

# Lint multiple files
gosqlx lint query1.sql query2.sql

# Lint with glob pattern
gosqlx lint "*.sql"

# Lint directory recursively
gosqlx lint -r ./queries/

# Auto-fix violations where possible
gosqlx lint --auto-fix query.sql

# Auto-fix directory
gosqlx lint --auto-fix -r ./queries/

# Set maximum line length (L005 rule)
gosqlx lint --max-length 120 query.sql

# Fail on warnings (useful for CI)
gosqlx lint --fail-on-warn query.sql

# Lint with custom pattern
gosqlx lint -r --pattern "*.sql" ./src/
```

#### Pipeline/Stdin Examples

```bash
# Lint from stdin
echo "SELECT * FROM users" | gosqlx lint

# Pipe file contents
cat query.sql | gosqlx lint

# Explicit stdin marker
gosqlx lint -
```

#### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No error-severity violations (warnings and info are reported but do not fail the run without `--fail-on-warn`) |
| 1 | An error-severity violation (for example L002 mixed indentation), a warning with `--fail-on-warn`, a syntax error, a file that cannot be read, or a `--security` finding |

> The exit code is the same whether the SQL comes from a file, an inline argument or stdin.
> Info violations (L005, L006, L008, L010) never fail the run, with or without `--fail-on-warn`.
> From v1.9.0 until v1.19.0, files exited 1 on any violation while stdin and inline SQL
> did not; use `--fail-on-warn` to keep failing CI on warnings.
>
> SQL that does not tokenize or parse is reported as a syntax error and exits 1; the style
> rules that need no parse tree still report their violations. With `--auto-fix` the exit code
> reflects what is left after the fixes. Input with no statements (empty, comments or only `;`)
> exits 0 unless a whitespace rule fires (a line of spaces is L001, a warning). `lint` reads
> `.gosqlx.yml` like the other commands: a broken file is an error, and `validate.dialect` is the
> default dialect unless `--dialect` is given.

```bash
echo 'SELEC 1' | gosqlx lint
# Syntax error: Error E2002 at line 1, column 1: expected statement, got IDENTIFIER
# (exit code 1)
```

---

### `gosqlx lsp` - Language Server Protocol

Start the LSP server for IDE integration with real-time diagnostics, formatting, and autocomplete.

#### Syntax

```bash
gosqlx lsp [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--log` | string | - | Log file path (optional, for debugging) |

#### Features

- **Real-time Diagnostics**: Syntax error detection as you type
- **Formatting**: SQL code formatting with customizable options
- **Hover Documentation**: Keyword and function documentation (60+ keywords)
- **Code Completion**: SQL autocomplete (100+ keywords, 22 snippets)
- **Document Symbols**: SQL statement outline navigation
- **Definition, References and Rename**: Tables, views, aliases and common table expressions in the open file
- **Signature Help**: Function signatures (20+ SQL functions)
- **Code Actions**: Quick fixes (add semicolon, uppercase keywords)

#### Examples

```bash
# Start LSP server on stdio
gosqlx lsp

# Start with logging enabled (for debugging)
gosqlx lsp --log /tmp/gosqlx-lsp.log

# Start with verbose logging
gosqlx lsp --log /var/log/gosqlx-lsp.log -v
```

#### IDE Integration

##### VSCode

Install the official GoSQLX VSCode extension or configure manually:

```json
// settings.json
{
  "gosqlx.enable": true,
  "gosqlx.executablePath": "gosqlx",
  "gosqlx.format.indentSize": 2,
  "gosqlx.format.uppercaseKeywords": true,
  "gosqlx.dialect": "postgresql"
}
```

##### Neovim (nvim-lspconfig)

```lua
require('lspconfig.configs').gosqlx = {
  default_config = {
    cmd = { 'gosqlx', 'lsp' },
    filetypes = { 'sql' },
    root_dir = function() return vim.fn.getcwd() end,
  },
}
require('lspconfig').gosqlx.setup{}
```

##### Emacs (lsp-mode)

```elisp
(lsp-register-client
  (make-lsp-client
    :new-connection (lsp-stdio-connection '("gosqlx" "lsp"))
    :major-modes '(sql-mode)
    :server-id 'gosqlx))
```

See [LSP Guide](LSP_GUIDE.md) for complete LSP documentation.

---

### `gosqlx highlight` - Syntax Highlighting

Syntax-highlight SQL as ANSI terminal colors, an HTML fragment or a standalone HTML page, a stylesheet, or JSON spans. Highlighting is lexical and never fails: SQL is highlighted up to the first lexical error and the rest is marked as an error. Alias: `hl`. See [Syntax Highlighting](HIGHLIGHTING.md) for the categories and the Go API.

#### Syntax

```bash
gosqlx highlight [file|query] [flags]
gosqlx hl [file|query] [flags]
```

Pass a file, an inline query, or `-` (or pipe SQL on stdin) to read from stdin. The `css` format reads no input.

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-f, --format` | string | `ansi` | Output format: `ansi`, `html`, `json`, `css` |
| `--theme` | string | `dark` | Color theme: `dark`, `light`, `mono` |
| `--dialect` | string | generic keyword set | SQL dialect: `generic`, `postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`, `clickhouse`, `duckdb` |
| `--color` | string | `auto` | ANSI coloring: `auto`, `always`, `never` (ANSI format only) |
| `--standalone` | bool | false | Emit a complete HTML document with an inline stylesheet (HTML format only) |
| `-o, --output` | string | stdout | Write output to a file (global flag) |

`--color auto` colors output only when stdout is a terminal and `NO_COLOR` is unset. `--color always` ignores both. `COLORTERM=truecolor` or `COLORTERM=24bit` selects 24-bit color; otherwise the 256-color palette is used.

#### Formats

| Format | Output |
|--------|--------|
| `ansi` | ANSI escape sequences (default). Without color, the SQL is printed unchanged. |
| `html` | `<pre class="gsx-highlight"><code>` with `<span class="gsx-<category>">` elements. |
| `json` | Array of `{start, end, category, text, line, column}`. `start` and `end` are 0-based byte offsets (`end` exclusive); `line` and `column` are 1-based, with `column` counted in bytes. |
| `css` | Stylesheet for `--theme`, matching the HTML class names. |

#### Examples

```bash
# Colored output in the terminal
gosqlx highlight query.sql
gosqlx hl "SELECT * FROM users WHERE id = 1"

# Theme for light terminals, and keep colors when piping to a pager
gosqlx highlight --theme light query.sql
gosqlx highlight --color always query.sql | less -R

# Dialect-specific keywords
gosqlx highlight --dialect mysql query.sql

# HTML fragment, or a complete page written to a file
gosqlx highlight -f html query.sql > query.html
gosqlx highlight -f html --standalone -o out.html query.sql

# Stylesheet for the -f html output
gosqlx highlight -f css --theme dark > gosqlx.css

# Spans for editors and tools
gosqlx highlight -f json "SELECT 1"

# Stdin
echo "SELECT 1" | gosqlx highlight
gosqlx highlight < query.sql
```

An inline query is detected by the same rules as the other commands (see [Input Methods](#input-methods)). `gosqlx highlight` checks the [file size limit](#file-size-limits) before highlighting a file.

---

### `gosqlx transpile` - Convert SQL Between Dialects

Parse SQL in one dialect and write it for another, applying the rewrite rules
registered for that pair. The same engine backs `gosqlx.Transpile` in Go.

Coverage is best-effort, and the guarantee is limited to what the tool can
check: `transpile` translates a construct correctly or exits 1 with an error
that names it for every construct in its tables (listed below), and for any
output that a named database target's parser rejects, including BigQuery and
Redshift. Generic/default targets keep their permissive output. It cannot know
what a function name means, so a function that is not in the tables passes through
unchanged if the target parser accepts a call with that name. For example,
`DATE_FORMAT` is checked and refused for most targets, but a vendor function
that the tables do not list is not. Constructs that are valid in both dialects
but return different results are rewritten where the tree proves the meaning
(see [Semantic rewrites](#semantic-rewrites)); the rest are copied unchanged:
see
[Semantic differences transpile does not translate](#semantic-differences-transpile-does-not-translate).
Syntax that the target engine itself rejects is checked for PostgreSQL, MySQL,
MariaDB, SQLite, SQL Server, Oracle and ClickHouse. For Snowflake, BigQuery,
Redshift and `generic` the check is partial or missing, so success there does
not mean that the engine accepts the output.
Review the output of a migration before you run it.

When a query or script holds several constructs the target cannot express, the
error lists them together with their statement and position, so they can be
fixed in one pass. The list can still be incomplete: a rewrite that fails ends the
checks of its statement, a script with parameters is not checked statement by
statement with the target's parser, and SQL that does not parse in the source dialect is
reported before any of these checks.

Comments are kept, next to the code they were written against where the output
still has it, and otherwise in front of their statement. They are written in a form the
target reads as a comment: MySQL `# note` becomes `-- note`, and a nested
`/* */` is unnested for targets that do not nest. Optimizer hints (`/*+ */`)
and MySQL and MariaDB executable comments (`/*! */`) address the source
engine, so another dialect gets them as plain comments (`/* + */`, `/* ! */`)
that do nothing; translate their content yourself if the target needs it. With
the same source and target dialect they are kept as written, and a hint that
cannot be put back at its place is an error, as in `gosqlx format`.

#### Syntax

```bash
gosqlx transpile [SQL|file] [flags]
```

Pass the SQL or a file path as one argument, or pipe it on stdin (no argument or `-`).
An argument that names no file is SQL, even compact SQL with path characters such as
`SELECT[a]FROM[t]`; when it does not transpile either, the error also reports the missing file.
Input with no statements (empty, whitespace, comments or only `;`) prints nothing and exits 0
from every source.

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--from` | string | `mysql` | Source dialect: `generic`, `postgresql`, `mysql`, `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`, `redshift`, `clickhouse`, `duckdb` (case-insensitive). `duckdb` is parsed and formatted but not translated yet: with any other dialect it is an error |
| `--to` | string | `postgres` | Target dialect, same names as `--from` |
| `--schema` | string | none | File with the `CREATE TABLE` statements of the source, read for column types and unique keys (see [Translating with a schema](#translating-with-a-schema)) |
| `-o, --output` | string | stdout | Write the result to a file (global flag) |

Both flags also accept the aliases listed under
[Dialect Names and Aliases](#dialect-names-and-aliases). `-f, --format` is not supported by this command.

#### Examples

```bash
# MySQL to PostgreSQL
gosqlx transpile --from mysql --to postgres "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)"
# CREATE TABLE t (id SERIAL PRIMARY KEY)

# Read from stdin
echo "SELECT * FROM users WHERE name ILIKE '%alice%'" | gosqlx transpile --from postgres --to mysql

# Write to a file
gosqlx transpile --from mysql --to postgres -o out.sql "SELECT 1"
```

The checks are written for these engine releases: MySQL 8.4 LTS (MySQL 8.0
reached end of life in April 2026), MariaDB 11, PostgreSQL 17, SQL Server 2019
and later, Oracle 19c (forms that need Oracle 23ai, such as `QUALIFY` and
`GROUP BY ALL`, are refused), SQLite 3, and current ClickHouse.
They were run against live PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server
(Azure SQL Edge), Oracle 23ai, ClickHouse and SQLite 3.54 engines. Snowflake,
BigQuery and Redshift entries come from their documentation.

Strings and quoted identifiers
are written with the target dialect's escape rules and delimiters, and
dialect-specific operators are mapped. `^` is exponentiation in PostgreSQL and
bitwise XOR in MySQL, MariaDB and SQL Server; PostgreSQL `@` and `|/` become
`ABS()` and `SQRT()`. PostgreSQL `||/` becomes `CBRT()` only for Snowflake and
ClickHouse; other targets, MySQL included, have no `CBRT()` and return an
error. Something the target cannot express
returns an error and exit code 1 instead of SQL with a different meaning:

```bash
gosqlx transpile --from mysql --to postgres "SELECT \`Order Id\` FROM t WHERE n = 'it\\'s'"
# SELECT "Order Id" FROM t WHERE n = 'it''s'

gosqlx transpile --from pg --to mysql "SELECT 2 ^ 3"
# SELECT POWER(2, 3)

gosqlx transpile --from mysql --to postgres "SELECT a ^ b FROM t"
# SELECT a # b FROM t

gosqlx transpile --from mysql --to snowflake "SELECT a ^ b FROM t"
# SELECT BITXOR(a, b) FROM t

gosqlx transpile --from pg --to mysql "SELECT @ x, |/ y FROM t"
# SELECT ABS(x), SQRT(y) FROM t

gosqlx transpile --from mysql --to oracle "SELECT a ^ b FROM t"
# Error: transpile: rewrite: the bitwise XOR operator ^ has no equivalent in oracle

gosqlx transpile --from clickhouse --to oracle "SELECT a % 3, a % b FROM t"
# SELECT MOD(a, 3), MOD(a, NULLIF(b, 0)) FROM t

gosqlx transpile --from pg --to sqlserver "SELECT MOD(a + 1, b), 2 * MOD(a, b) FROM t"
# SELECT (a + 1) % b, 2 * (a % b) FROM t

gosqlx transpile --from sqlite --to postgresql "SELECT a % 3 FROM t"
# SELECT (a - a % 1) % 3 FROM t

gosqlx transpile --from oracle --to sqlserver "SELECT MOD(a, b) FROM t"
# SELECT CASE WHEN b = 0 THEN a ELSE a % NULLIF(b, 0) END FROM t
```

Modulo is spelled `%` everywhere except Oracle and BigQuery, `MOD(x, n)`
everywhere except SQL Server, and also `modulo(x, n)` in ClickHouse. The result
has the sign of the dividend in every engine (`-7 % 3` is `-1`, `7 % -3` is
`1`), so transpile changes the spelling:

- `%` (and the MySQL, MariaDB and ClickHouse `MOD` operator) becomes
  `MOD(x, n)` for Oracle and BigQuery.
- The MySQL, MariaDB and ClickHouse `MOD` operator (`a MOD b`) becomes `a % b`
  for the other targets.
- `MOD(x, n)` becomes `x % n` for SQL Server, with parentheses that keep its
  operands and its place in the expression.
- ClickHouse `modulo(x, n)` becomes `x % n`, or `MOD(x, n)` for Oracle and
  BigQuery.

Three cases change the value, so transpile also rewrites the operands:

- SQLite's `%` converts both operands to integers, truncating them
  (`-7.5 % 2` is `-1.0` there, `-1.5` elsewhere), and gives an integer for
  integer operands and a real otherwise (`7 % 4 / 2` is `1`, `7.5 % 2 / 2` is
  `0.5`). From SQLite, each operand of `%` that is not an integer literal or
  NULL is truncated in the target with a form that keeps its type:
  `x - x % 1` for PostgreSQL, `TRUNCATE(x, 0)` for MySQL and MariaDB,
  `ROUND(x, 0, 1)` for SQL Server, `TRUNC(x)` for Oracle, Snowflake and
  Redshift, `toInt64(x)` for ClickHouse and `TRUNC(CAST(x AS NUMERIC))` for
  BigQuery (whose `/`, like ClickHouse's, always returns a float). A string
  operand (`'12abc' % 5`, which SQLite reads as `12 % 5`) is refused, and so
  is a PostgreSQL operand that is not safe to write twice (a subquery, `CASE`
  or a function such as `random()`). SQLite's `mod()` function keeps the
  fraction and is not converted.
- Oracle's `MOD(x, 0)` returns `x`, where the other engines return NULL or
  fail. Sent to Oracle, a `%` or `MOD` divisor that is not a non-zero integer
  literal is written `NULLIF(n, 0)`. Sent from Oracle, such a `MOD(x, n)`
  becomes `CASE WHEN n = 0 THEN x ELSE MOD(x, NULLIF(n, 0)) END` (with
  `x % NULLIF(n, 0)` for SQL Server). That writes `x` and `n` twice, so it is
  refused when either is not safe to evaluate twice: a subquery, `CASE`
  (including a nested guarded `MOD`), a window or aggregate call, or a function
  other than `ABS`, `CEIL`, `COALESCE`, `FLOOR`, `MOD`, `NULLIF`, `NVL`,
  `ROUND`, `SIGN` and `TRUNC`.
- ClickHouse computes `%` of a Decimal by an integer on the scaled value
  (`toDecimal64(7.5, 1) % 2` is `0.1`, not `1.5`). Transpile does not know the
  column types, so a ClickHouse source with Decimal columns can give a
  different result on the target; float and integer operands match.

Otherwise a zero divisor keeps each engine's behaviour, as division does: NULL
on MySQL, MariaDB and SQLite, an error on PostgreSQL, SQL Server, ClickHouse and
BigQuery.

#### What translates and what fails

Translated, because the target has an exact equivalent:

| Source | Construct | Written as |
|--------|-----------|------------|
| MySQL, MariaDB | `"text"` (a string unless `ANSI_QUOTES` is set) | `'text'` |
| SQL Server | `'a' + 'b'`, `N'a' + col`, `CAST(a AS VARCHAR) + b`, `UPPER(a) + b` (a `+` chain with a string literal, a CAST or CONVERT to a character type, or a string function) | `'a' \|\| 'b'`, or `CONCAT(...)` for MySQL and MariaDB; an error for Oracle when an operand is not a literal (`\|\|` treats NULL as empty) |
| SQL Server | `ISNULL(a, b)` | `COALESCE(a, b)` |
| Oracle | `NVL(a, b)` | `COALESCE(a, b)` (kept for Snowflake and MariaDB) |
| MySQL, MariaDB | `TRIM(BOTH 'x' FROM v)`, `LEADING`, `TRAILING` or no direction, trimming spaces or one literal character, where `v` is a string literal, `NULL`, or a column or parameter written as `CAST(v AS CHAR)` | SQLite `TRIM(v, 'x')`, `LTRIM`, `RTRIM`. The cast promises that the value is text: on a `BLOB` the results can differ |
| PostgreSQL | `ARRAY[1, 2]` | `[1, 2]` for ClickHouse and Snowflake |
| Oracle | `SYSDATE` | `CURRENT_TIMESTAMP` (an error when it is an operand of `+` or `-`: Oracle adds days) |
| SQL Server | `GETDATE()` | `CURRENT_TIMESTAMP` (an error when it is an operand of `+` or `-`) |
| Oracle | `FROM DUAL` | dropped for targets that allow `SELECT` without `FROM`; kept for MySQL and MariaDB; an error with an alias or a join |
| Any but Oracle | `SELECT` without `FROM` (top level, set-operation branches, CTEs and subqueries) | `SELECT ... FROM DUAL` for Oracle |
| Oracle | `WHERE ROWNUM <= n` or `ROWNUM < n` as an `AND` term of a query with no `ORDER BY`, `GROUP BY`, `HAVING`, `DISTINCT`, aggregate or window function, row limit, `FOR UPDATE` or ordered derived table | `LIMIT n` (MySQL, MariaDB, SQLite), `FETCH FIRST n ROWS ONLY` (PostgreSQL, Snowflake, ClickHouse), `ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH FIRST n ROWS ONLY` (SQL Server) |

Refused with an error (exit code 1), unless the target dialect has the
construct. The error names the construct, its line and column in your SQL, and
what to write instead. A statement that the target's parser rejects for a
reason `transpile` cannot name is quoted from your SQL at the place where the
parser stopped:

- ClickHouse `FINAL`, `SAMPLE`, `ARRAY JOIN`, `WITH FILL`, `ORDER BY ALL` and
  lambdas.
- MySQL and MariaDB `REPLACE`, `INSERT IGNORE`, `UNSIGNED`, `FOR SYSTEM_TIME`
  and `SQL_CALC_FOUND_ROWS`.
- Table, index and `ALTER TABLE` options and storage clauses that the target
  engine rejects or reads differently; see [DDL options](#ddl-options). For ClickHouse, integer
  columns with `UNSIGNED` or `SIGNED` (`TINYINT` to `BIGINT`, not `MEDIUMINT`
  or `ZEROFILL`) are kept, because ClickHouse maps them to integers of the
  same range.
- MySQL and MariaDB `TRIM(... FROM v)` to SQLite where `v` is a bare column or
  parameter. It may be binary, and SQLite `TRIM` always returns text, which
  never equals a `BLOB`. Plain `TRIM(v)` is copied unchanged and has the same
  limit. SQLite's collation applies to the result, so letter case, trailing
  spaces and sort order can differ.
- `ON CONFLICT` and `ON DUPLICATE KEY UPDATE` where the target would store
  other rows, and always for Redshift and ClickHouse; see [Upserts](#upserts).
- `RETURNING`, `ARRAY[...]`, `FOR UPDATE` and sequence DDL for targets that do
  not have them. `RETURNING` and SQL Server `OUTPUT` are written as each other
  where both read the same row version.
- Snowflake `TRY_TO_*`, `PARSE_JSON`, `OBJECT_CONSTRUCT` and `ARRAY_CONSTRUCT`.
- `NEXTVAL` and `CURRVAL` for MySQL, SQLite, ClickHouse, BigQuery and Redshift,
  which have no sequences, and ClickHouse `ENGINE=` clauses
  (a lone `ENGINE = Memory` is kept for MySQL and MariaDB, which have the same
  in-memory engine).
- Oracle `CONNECT BY`, `ROWNUM` outside the forms in [Common forms](#common-forms),
  materialized view logs, `ALTER ... COMPILE` (views and
  materialized views included) and the other Oracle-only `ALTER VIEW` actions
  (`READ ONLY`, `READ WRITE`, `EDITIONABLE`, `NONEDITIONABLE` and view
  constraints).
- Snowflake `COPY INTO` and `CREATE TASK`.
- Bind parameters and engine variables that the target cannot bind the same
  way (see [Bind parameters and engine variables](#bind-parameters-and-engine-variables)).
- SQL Server `READPAST` and the locking hints for a target without `FOR UPDATE`,
  `OPTION (MAXRECURSION n)` with a bound, `FOR JSON`, `FOR XML`, `LEN` (it does
  not count trailing blanks) and other T-SQL functions.
- Functions that other dialects lack or read differently: MySQL and MariaDB
  `STR_TO_DATE`, `UNIX_TIMESTAMP`, `FROM_UNIXTIME`, `FIND_IN_SET`,
  `LAST_INSERT_ID`; PostgreSQL `ARRAY_AGG` and `AGE`; Oracle `MONTHS_BETWEEN`,
  `NEXT_DAY`, `LAST_DAY`, and `ADD_MONTHS` of a date that may be the last day of
  its month; plus the ones named above. Each is refused only for targets that
  do not spell it the same way. Date and text functions with an exact form are
  written in it, see [Common forms](#common-forms). For ClickHouse, two forms checked against the
  source engine are kept: `DATE_FORMAT(d, '...')` with a literal format that
  uses only `%Y %y %m %d %e %H %h %i %s %S %M %W %a %b %p %j %T %w %%`, and
  PostgreSQL `STRING_AGG(x, 'sep')` without `ORDER BY` or `OVER`.
- Procedural units kept as written (`CREATE PROCEDURE`, `FUNCTION`, `PACKAGE`,
  `TRIGGER`, `TYPE`, PostgreSQL `EVENT TRIGGER`, MySQL `EVENT`, external
  functions and libraries, Oracle `BEGIN`/`DECLARE` blocks, T-SQL `DECLARE`,
  BigQuery scripts, PostgreSQL `DO`) for a target of another procedural family,
  BigQuery and Redshift included: their body is the source dialect's
  procedural code. MySQL and MariaDB are one family, and so are PostgreSQL and
  Redshift (PL/pgSQL); generic keeps the unit as written. Between PostgreSQL
  and Redshift a unit is kept only when the target runs it. Redshift takes
  `CREATE PROCEDURE ... LANGUAGE plpgsql`
  ([CREATE PROCEDURE](https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_PROCEDURE.html))
  and `CREATE FUNCTION ... AS $$...$$ LANGUAGE sql | plpythonu`
  ([CREATE FUNCTION](https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_FUNCTION.html)),
  and has no `DO`, `CREATE TRIGGER`, `CREATE EVENT TRIGGER` or `CREATE TYPE`
  ([SQL commands](https://docs.aws.amazon.com/redshift/latest/dg/c_SQL_commands.html),
  [unsupported PostgreSQL features](https://docs.aws.amazon.com/redshift/latest/dg/c_unsupported-postgresql-features.html)),
  so a PL/pgSQL, plpython3u or C function and those statements are an error
  for Redshift. PostgreSQL has no `plpythonu` (removed in PostgreSQL 15),
  Lambda UDFs (`CREATE EXTERNAL FUNCTION`) or `CREATE LIBRARY`, so those
  Redshift units are an error for PostgreSQL. `CALL` is kept both ways.
  A PostgreSQL function or procedure kept for Redshift must also follow the
  Redshift grammar of the command: a SQL function takes argument data types
  only (no names), every function needs `VOLATILE`, `STABLE` or `IMMUTABLE`
  (none is added, since it decides how Redshift caches calls), returns one
  data type (no `SETOF` or `TABLE`), and a SQL function body is one `SELECT`
  without `FROM`, `INTO`, `WHERE`, `GROUP BY`, `ORDER BY` or `LIMIT`; a
  procedure takes `IN`, `OUT` or `INOUT` arguments (no `VARIADIC`), no
  argument defaults, at most 32 input and 32 output arguments, and
  `SET parameter TO value` (no `FROM CURRENT`). Other PostgreSQL clauses
  (`STRICT`, `SECURITY DEFINER` on a function, `PARALLEL`, `COST`,
  `TRANSFORM`, ...) are an error too, and the message names the reason.
- SQL-level prepared statements for a target that writes them differently:
  MySQL and MariaDB `PREPARE s FROM '...'`, `EXECUTE s USING @v` and
  `DEALLOCATE PREPARE s`; PostgreSQL and Redshift `PREPARE s AS ...`,
  `EXECUTE s (values)` and `DEALLOCATE s`. `EXECUTE s` and
  `DEALLOCATE PREPARE s` are kept between the two families; other targets
  have no such commands.
- Statements that belong to one engine: `SET` of a session setting, `SHOW`,
  `DESCRIBE`, `EXPLAIN` options, table locks, and `CREATE`, `ALTER` or `DROP`
  of extensions, policies, tablespaces, stages, dictionaries and similar
  objects. Kept where both engines read them: `SET ROLE name`,
  `SET TRANSACTION`, `GRANT` or `REVOKE` of `SELECT`, `INSERT`, `UPDATE`,
  `DELETE` or `ALL PRIVILEGES` on one named table to one or more names (also
  on `database.*` between MySQL, MariaDB and ClickHouse, and of `EXECUTE`
  between Oracle and SQL Server), `GRANT role TO name`, plain `EXPLAIN`,
  `EXPLAIN ANALYZE` of a query between MySQL, PostgreSQL and ClickHouse, and
  `SHOW TABLES [FROM db] [LIKE 'x']` and `SHOW DATABASES` between MySQL,
  MariaDB and ClickHouse.
- `MERGE`, `LATERAL`, `TABLESAMPLE`, `TRY_CAST`, `ANY` / `ALL` over an array,
  materialized views, `CREATE OR REPLACE` and `IF [NOT] EXISTS` guards for a
  target without them, `ALTER TABLE` actions the target spells differently,
  and names with more parts than the target reads (two for MySQL, MariaDB,
  SQLite, Oracle and ClickHouse, three for PostgreSQL).
- Other forms the target rejects: `JOIN ... USING`, `NATURAL JOIN` and
  row-value `IN` (SQL Server); `FULL OUTER JOIN` (MySQL, MariaDB); `->` and
  `->>` where the target has no operator; table functions; partial and
  expression indexes; `ON UPDATE` actions (Oracle); `WITH` before `UPDATE` or
  `DELETE`; and a bare column name that is reserved in Oracle (quote it in the
  source). Where an exact form exists it is written instead: aggregate
  `FILTER`, `IF` and `countIf` as `CASE`, `IS [NOT] DISTINCT FROM`, boolean
  values and conditions for SQL Server and Oracle, inline named windows,
  `SUBSTR` for Oracle, and quoted reserved words used as names or aliases.
- For Oracle: `SELECT ... INTO new_table` (use `CREATE TABLE ... AS SELECT`)
  and a bare `OFFSET n` without `ROWS` or a limit (Oracle requires
  `OFFSET n ROWS`).
- Intervals of one unit and a whole number are written as the target reads
  them (`INTERVAL 30 DAY` or `INTERVAL '30 DAY'`). An interval with several
  units or a computed amount is an error between the two spellings.
- A window `RANGE` with a value `PRECEDING` or `FOLLOWING` for SQL Server, and
  with an `INTERVAL` for MariaDB. For MySQL and MariaDB such a window takes one
  sort key, so it is also an error where the `NULL` order of the source would
  need a second one: with an `UNBOUNDED` end, or in a named window.
- `INTERVAL` expressions for SQLite, SQL Server (when no rewrite applies) and
  Oracle (except the `INTERVAL '3' MONTH` form).
- Grouping forms the target engine does not run (Snowflake, BigQuery and
  Redshift are checked from their documentation; a form it does not confirm
  is refused):
  - `GROUP BY ... WITH ROLLUP` for SQLite, `WITH CUBE` for MySQL, MariaDB and
    SQLite, either one after `GROUP BY ALL` for a target without
    the `WITH` form (there are no columns to put under `ROLLUP(...)`), and
    ClickHouse `WITH TOTALS`. Where the target has `ROLLUP(...)` /
    `CUBE(...)`, the modifier is rewritten instead (see the rewrite table
    below).
  - `ROLLUP(...)`, `CUBE(...)`, `GROUPING SETS` and `GROUPING()` for SQLite;
    `CUBE(...)` and `GROUPING SETS` for MySQL and MariaDB; `ROLLUP(...)` for
    MariaDB unless it becomes `WITH ROLLUP`.
  - A grouping form next to another `GROUP BY` key (`GROUP BY a, ROLLUP(b)`)
    for MySQL, MariaDB, ClickHouse and BigQuery. Redshift keeps plain keys
    followed by one `ROLLUP(...)` or `CUBE(...)`, Snowflake plain keys
    followed by one `ROLLUP(...)`, `CUBE(...)` or `GROUPING SETS`.
  - A row value inside `ROLLUP(...)`, `CUBE(...)` or a grouping set
    (`ROLLUP(a, (a, b))`) for MySQL and Snowflake; `ROLLUP(...)` / `CUBE(...)`
    inside `GROUPING SETS` for ClickHouse and Snowflake; `GROUPING SETS`
    inside `GROUPING SETS` for every target but PostgreSQL and Redshift.
  - For MariaDB, `WITH ROLLUP` or `ROLLUP(...)` together with `ORDER BY` in the
    same `SELECT` (error 1221; sort in an enclosing `SELECT`) and
    `GROUPING()`, which MariaDB does not have. For MySQL, `GROUPING()` in a
    `SELECT` without `ROLLUP` (error 1111).
  - A positional key (`GROUP BY 1`, also inside `ROLLUP(...)`, `CUBE(...)` or
    `GROUPING SETS`) for Oracle and SQL Server, which read it as a constant
    (ORA-03162, error 164), and for Redshift inside those forms.
  - The reverse: an integer key from an Oracle or SQL Server source for every
    other target, which reads it as a select-list position. Oracle (with
    `group_by_position_enabled` FALSE, the default) reads `GROUP BY 1` as a
    constant, also inside `ROLLUP(...)`, `CUBE(...)` and `GROUPING SETS`; SQL
    Server rejects it (error 164).
  - For MySQL, MariaDB, SQLite, SQL Server, Snowflake, BigQuery and Redshift,
    a row value key `(a, b)` that cannot be written as its columns (see the
    rewrite table below): one holding an integer, which PostgreSQL reads as a
    position but Oracle and ClickHouse as a constant, unless the source is
    PostgreSQL, and one under `WITH ROLLUP` / `WITH CUBE`, which makes one
    level for the whole row. For the same reason a row key holding an integer
    is refused for PostgreSQL from any other source.
- A ClickHouse select-list alias reference that cannot be written as the
  aliased expression (see the rewrite table below): an alias of an aggregate,
  window function or subquery used in `GROUP BY`, of an aggregate or window
  function used in `WHERE` or `JOIN ... ON`, of a window function used in
  `HAVING`, aliases that refer to each other, and an alias of a constant used
  as a bare `GROUP BY` key (a literal, or for SQL Server any expression
  without a column). ClickHouse rejects the first four itself. It resolves
  alias cycles its own way: it rejects some (`UNKNOWN_IDENTIFIER`) and runs
  others, so `SELECT a AS b, b AS a` returns the columns swapped. Also
  refused: an alias of a nondeterministic call (`rand()`,
  `generateUUIDv4()`, ...) read elsewhere in the `SELECT`, which ClickHouse
  computes once per row and each written-out copy would compute again, and
  aliases whose references would expand past 10,000 expression nodes (each
  alias of a chain such as `a1 + a1 AS a2` doubles it). Compute such an
  alias in a subquery and read its column in the outer query.
- A MySQL, MariaDB or BigQuery `"text"` used as a bare `ORDER BY` or `GROUP BY`
  key: those dialects read it as a constant, other targets would read a column.
  Write the column name with backticks.
- Anything else the target dialect's parser rejects in the output; the error
  quotes the first rejected text and its position in the output.

Known limits (they pass through, because the tool cannot tell from the SQL
alone):

- A function that no table lists, such as a vendor function with no standard
  spelling.
- SQL Server `a + b` over two columns stays an addition; it is concatenation
  only when the tree proves a string operand (see the table above).
- `SYSDATE`, `GETDATE()` and the date functions are checked as listed; other
  date behaviour that differs by engine is not.
- Constructs that both dialects accept but evaluate differently and that the
  tree cannot pin down (`LAG`/`LEAD` on ClickHouse, division of columns,
  collation); see
  [Semantic differences transpile does not translate](#semantic-differences-transpile-does-not-translate).
- Generic as the source or the target copies parameters as written: the
  generic dialect does not say how a driver binds them. `?` parameters still
  keep their source order, so MySQL, MariaDB and SQLite `LIMIT ?, ?` stays
  `LIMIT ?, ?` for generic.
- Text inside a string literal is not examined, such as the statement text of
  MySQL `PREPARE s FROM '...'` kept for MariaDB or generic.
- `ROLLUP`, `CUBE`, `GROUPING SETS` and `WITH ROLLUP` / `WITH CUBE` are
  translated from ClickHouse with the standard meaning, where a subtotal row
  holds `NULL` in the keys it does not group by. ClickHouse writes the key
  type's default value (`0`, `''`) there instead for a key column that is not
  `Nullable`, unless the query sets `group_by_use_nulls = 1`, so the subtotal
  rows can show `0` in the source and `NULL` in the target. `transpile` does
  not know the column types (see
  [Semantic differences transpile does not translate](#semantic-differences-transpile-does-not-translate)).
  To ClickHouse, the setting is added (see [Semantic rewrites](#semantic-rewrites)).
- A select-list alias used as a bare `GROUP BY` key is copied from every
  source but ClickHouse. PostgreSQL, MySQL, MariaDB, SQLite and Oracle read a
  `GROUP BY` name as a table column first, and `transpile` cannot see the
  tables, so it cannot tell an alias key from a column key. Oracle reads alias
  keys from 23ai on, also inside `ROLLUP(...)` / `CUBE(...)`; Oracle 19c
  reports an invalid identifier (ORA-00904). SQL Server reads only columns
  there: a copied key means the same column, or fails with error 207 when the
  source meant the alias. Write the expression in the source `GROUP BY` for
  SQL Server. From ClickHouse, which reads the alias first, the key is
  written as the aliased expression for every target (see the rewrite table
  below).

#### Bind parameters and engine variables

The same spelling binds differently across engines: `?` is the next
parameter in MySQL, SQLite, BigQuery and Snowflake; `$1` is parameter 1 in PostgreSQL
but a named parameter in SQLite (numbered by first use) and a staged-file
column in Snowflake; `@v` is a session variable in MySQL, a declared variable
in SQL Server, a named parameter in SQLite and BigQuery, and the
absolute-value operator applied to `v` in PostgreSQL. `transpile` numbers the
parameters of each statement in source order and writes each one in the form
the target binds the same way, or fails with an error at the parameter
(exit code 1). Same-dialect runs and a generic source keep the parameters
as written.

| Source form | PostgreSQL, Redshift | MySQL, MariaDB | SQLite | Oracle | BigQuery | Snowflake |
|---|---|---|---|---|---|---|
| `?` (SQLite, MySQL, MariaDB, BigQuery, Snowflake) | `$1..$n` | `?` | `?` | `:1..:n` | `?` | `?` |
| SQLite `?NNN` | `$NNN` | `?` | kept | `:NNN` | `?` | `?`, or `:NNN` when the order changes |
| PostgreSQL / Redshift `$n`, Snowflake `:N` | `$n` | `?` | `?`, or `?n` when the order changes | `:n` | `?` | `?`, or `:n` when the order changes |
| SQLite `$1..$n` | kept when first used in the order 1..n | error | kept | `:1..:n` when first used in the order 1..n, each once | error | `?` or `:n`, when first used in the order 1..n |
| SQLite `:name`, `$name`, `@name` | error | error | kept | `:name` | `@name` | error |
| Oracle `:1..:n`, each once, in order | `$1..$n` | `?` | `:n` | kept | `?` | `?` |
| Oracle `:name`, other `:n` | error | error | `:name`, `:n` | kept | `@name` (names only) | error |
| BigQuery `@name` | error | error | `@name` | `:name` | kept | error |

Snowflake binds `?` (qmark) and `:N` (numeric binding: parameter N, which may
be used more than once) on the server, in its connectors and SQL API
([Python connector, binding data](https://docs.snowflake.com/en/developer-guide/python-connector/python-connector-example#qmark-or-numeric-binding),
[SQL API bind variables](https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#using-bind-variables-in-a-statement)).
The Snowflake dialect reads `?` and `:N` (colon and digits together) where an
operand starts, including after `FROM`, `FOR`, `IN`, `ESCAPE`,
`FETCH FIRST`/`NEXT` and `TRIM(BOTH`/`LEADING`/`TRAILING`; after an operand
`?` stays an operator and `:` a path (`v:a`), so `first ? 'a'` still applies
`?` to a column named `first`. A Snowflake statement that mixes `?` and `:N`
is an error, and so is `:N` with a leading zero (`:01`) for other targets:
Snowflake documents `:1..:n` only.

- Oracle binds `:1` by name or by position depending on the driver
  (`EXECUTE IMMEDIATE ... USING` binds by position, so `:1 OR :1` takes two
  values). The two agree only when the k-th bind variable is `:k` and each is
  used once, so only that form is carried to the targets that bind by
  position (PostgreSQL, Redshift, MySQL, MariaDB, BigQuery, Snowflake); a
  repeated, out-of-order or zero-padded `:n` (`:2, :1`, `:1 OR :1`, `:01`)
  is an error for them.
- Targets that bind by position (`?` and Oracle `:n`) need every parameter
  used once, in increasing order, in the output as well: PostgreSQL
  `a = $2 AND b = $1` or `LIMIT $1 OFFSET $2` for Oracle (which writes
  `OFFSET .. FETCH`) is an error. The same holds for SQLite `$1..$n` (and
  `:1..:n`) sent to Oracle: `a = $1 OR b = $1` is an error. SQLite writes
  `?n` and Snowflake `:n` instead, which bind by number. Every number from 1
  to n must be used. `$0`, `?0` and Snowflake `:0` are an error for every
  other target, generic included ("PostgreSQL parameters start at $1").
- A statement that mixes positional and named parameters is an error.
- Oracle and BigQuery fold name case, so SQLite `:a` and `:A` (or `:a` and
  `$a`, two parameters in SQLite) in one statement are an error. Oracle
  rejects a reserved word (ORA-01745, such as `:from`; the list was checked
  against Oracle 23ai), a name that does not start with a letter (`:_x`), a
  symbol in the name (`:a€`, ORA-00911) and a name longer than 128 bytes
  (ORA-00972), so these are errors. Letters and digits of any script are
  accepted (`:größe`, `:日本`). BigQuery needs a letter or `_` first.
- Oracle `:name` is carried as a name (`:name`, `@name`) on the contract that
  the caller binds Oracle statements by name. A name used more than once is
  one parameter only when bound by name: bound by position, Oracle counts
  each occurrence of a SQL statement's bind variables. Positional targets
  (PostgreSQL, MySQL, Snowflake) refuse Oracle `:name`, so the contract only
  matters for SQLite and BigQuery.
- The SQLite dialect reads a parameter as SQLite does: `:1a`, `$1a` and `@1`
  are one parameter, and so are the Tcl-style `$a::b`, `$::a` and `$a(1)`
  (SQLite has no `::` cast, so `$a::b` is not a cast there).
- SQL Server (named `@p` parameters its caller declares) and ClickHouse (typed
  `{name:Type}`) bind none of these forms: every parameter is an error for
  them.
- Engine variables carry only within MySQL and MariaDB: MySQL and MariaDB
  `@v` and `@@v`, SQL Server `@v` and `@@ROWCOUNT`, BigQuery `@@v`, Snowflake
  `$v`, staged-file column `$1` and `@stage`, and ClickHouse `{v:UInt8}` are
  an error for every other target.
- A parameter in a part of the statement the transpiler copies as text
  (`XMLTABLE`) is an error, because it cannot be rewritten. Text inside string
  literals is not examined.
- Placeholders inside a procedure, function, trigger or block that is kept as
  written (Oracle `:NEW.col`, a SQL Server procedure's `@p`) belong to its
  procedural language: the unit as a whole follows the procedural-body rule
  above (an error for every target of another procedural family, kept for
  generic).

```bash
gosqlx transpile --from sqlite --to postgres "SELECT * FROM t WHERE a = ? AND b = ?"
# SELECT * FROM t WHERE a = $1 AND b = $2

gosqlx transpile --from mysql --to postgres "SELECT id FROM t ORDER BY id LIMIT ?, ?"
# SELECT id FROM t ORDER BY id NULLS FIRST LIMIT $2 OFFSET $1

gosqlx transpile --from postgres --to snowflake "SELECT * FROM t WHERE a = \$2 OR b = \$1"
# SELECT * FROM t WHERE a = :2 OR b = :1

gosqlx transpile --from mysql --to postgres "SELECT @v - 1"
# Error: transpile: rewrite: MySQL user variable @v has no equivalent in postgresql (line 1, column 8); engine variables do not carry across engines; pass the value as a parameter
```

A MySQL, MariaDB or BigQuery `"text"` also becomes `'text'` when the source and
the target dialect are the same, because writing it back as a delimited name
would change its meaning. A `"name"` in a name position (`SET "a" = 1`,
`USING ("a")`, a column list) stays a name.

```bash
gosqlx transpile --from mysql --to postgres 'SELECT * FROM users WHERE name = "Bob"'
# SELECT * FROM users WHERE name = 'Bob'

gosqlx transpile --from sqlserver --to postgres "SELECT 'a' + 'b'"
# SELECT 'a' || 'b'

gosqlx transpile --from clickhouse --to postgres "SELECT user_id FROM events FINAL LIMIT 3"
# Error: transpile: rewrite: ClickHouse FINAL is not supported in postgresql and has no safe equivalent (line 1, column 1)

# Several constructs are reported together
gosqlx transpile --from sqlserver --to oracle "SELECT LEN(a) FROM t; SELECT NEWID()"
# Error: transpile: rewrite: 2 constructs cannot be translated to oracle:
#   - statement 1: LEN() (sqlserver function) is not supported in oracle and has no safe equivalent (line 1, column 8)
#   - statement 2: NEWID() (sqlserver function) is not supported in oracle and has no safe equivalent (line 1, column 30)
```

Rewrites are chosen by the construct and the target dialect, whatever the
source dialect is (MariaDB uses the MySQL rules). Covered today:

| Construct | Target |
|-----------|--------|
| `ILIKE` to `LOWER(a) LIKE LOWER(b)` | MySQL, MariaDB, SQL Server, Oracle, SQLite |
| `FETCH FIRST` / `OFFSET ... FETCH` to `LIMIT` / `OFFSET` (an `OFFSET` alone gets `LIMIT 18446744073709551615`, or `LIMIT -1` on SQLite) | MySQL, MariaDB, SQLite |
| `||` to `+` with `CAST(... AS NVARCHAR(MAX))` on non-literal operands | SQL Server |
| `||` to `CONCAT()`; `||` as OR to `OR` | MySQL, MariaDB; other targets |
| `START TRANSACTION` to `BEGIN TRANSACTION` | SQL Server, SQLite |
| `DATE '...'` / `TIMESTAMP '...'` to `CAST(... AS DATE / DATETIME2)` | SQL Server |
| `DATE '...'` / `TIMESTAMP '...'` to `DATE('...')` / `DATETIME('...')` (refused with fractional seconds, a UTC offset or a value that is not ISO 8601) | SQLite |
| `EXTRACT`, `SUBSTRING ... FROM ... FOR`, `CURRENT_DATE`, `+ INTERVAL`, `TRUE` / `FALSE` | SQL Server (`TRUE` / `FALSE` also Oracle) |
| bare `VALUES (...)` to `VALUES ROW(...)` | MySQL |
| `GROUP BY a, b WITH ROLLUP` / `WITH CUBE` to `GROUP BY ROLLUP(a, b)` / `CUBE(a, b)` | PostgreSQL, Oracle, Snowflake, BigQuery, Redshift |
| `GROUP BY ROLLUP(a, b)` (the whole `GROUP BY`, no `ORDER BY`) to `GROUP BY a, b WITH ROLLUP` | MariaDB |
| `GROUP BY (a, b)` (a row value key) to `GROUP BY a, b` | MySQL, MariaDB, SQLite, SQL Server, Snowflake, BigQuery, Redshift |
| a ClickHouse select-list alias used elsewhere in the `SELECT` (`SELECT abs(x - 7) AS x ... WHERE x = 1`, `GROUP BY x`, `GROUP BY x + 1`, `HAVING cnt > 5`, `k * 2 AS m`) to the aliased expression: ClickHouse reads the alias, the other engines a column. A bare `ORDER BY` or `DISTINCT ON` key is kept | every target |
| `VALUES ROW(...)` to `VALUES (...)` | every target but MySQL |
| `AUTO_INCREMENT`, `AUTOINCREMENT`, `IDENTITY(1,1)` | PostgreSQL, MySQL, MariaDB, SQLite, SQL Server, Oracle |
| `IFF`, `IIF`, `ISNULL`, `IFNULL`, `NVL`, `ZEROIFNULL`, `NULLIFZERO`, `NOW` | targets without the name |
| ClickHouse `==`, `count()`, column types; SQL Server `NVARCHAR`, `BIT`, `DATETIME2`, ... types | other targets |

Refused instead of rewritten (the output would be invalid or read differently):
a MySQL / MariaDB `||` (logical OR) to SQL Server outside a `WHERE`, `HAVING`,
`ON` or `CASE WHEN` condition or between non-comparison operands; `||` on an
`ARRAY[...]` or JSON-cast operand to SQL Server or MySQL / MariaDB;
`ILIKE ANY` / `ILIKE ALL` to a target without `ILIKE`; a `VALUES` list inside
`IN (...)` to Oracle or SQL Server; a `VALUES` query outside `FROM` (a
statement, set operand, CTE body or scalar, `ANY` or `ALL` subquery) to Oracle
or SQL Server, a `VALUES` statement or set operand to ClickHouse, and a
`VALUES` derived table without column names to SQL Server; the function
`VALUES(col)` to MySQL / MariaDB from any other source (there it names the new
row of `ON DUPLICATE KEY UPDATE`), and from MySQL / MariaDB to any other
target.

```bash
gosqlx transpile --from clickhouse --to mysql "SELECT * FROM t WHERE url ILIKE '%p%'"
# SELECT * FROM t WHERE LOWER(url) LIKE LOWER('%p%')

gosqlx transpile --from postgres --to sqlserver "SELECT first || ' ' || last FROM t"
# SELECT CAST(first AS NVARCHAR(MAX)) + ' ' + CAST(last AS NVARCHAR(MAX)) FROM t

gosqlx transpile --from mysql --to postgres "SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP"
# SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, b)
```

Coverage is best-effort, not exhaustive. Vendor syntax without a rewrite never
reaches the output unchecked: it is refused with the errors listed above.

A SQL Server script with `GO` separators returns an error for any other target
dialect, because batch scopes and repeat counts cannot be represented there.

#### Semantic rewrites

Some SQL is valid in both dialects but the engines return different results
for it. Where the tree proves what the source means, `transpile` rewrites it so
the target returns the same rows; where it cannot, it exits 1 with an error
that names the construct. Each rewrite was compared row by row on PostgreSQL
17, MySQL 8.4, MariaDB 11.8, SQL Server (Azure SQL Edge, 2019 engine), Oracle
23ai, ClickHouse 26.11 and SQLite 3.54 with default server settings; the
Snowflake, Redshift and BigQuery defaults follow their documentation.

| Construct | Engines differ | `transpile` writes |
|---|---|---|
| `ORDER BY v`, `ORDER BY v DESC` (every ORDER BY: query, set operation, window, `WITHIN GROUP`, `STRING_AGG` / `GROUP_CONCAT`) | NULLs sort last ascending on PostgreSQL, Oracle and Snowflake, first on MySQL, MariaDB, SQL Server, SQLite and BigQuery; ClickHouse sorts them last both ways | The source's placement: `NULLS FIRST` / `NULLS LAST` where the target accepts it, else a leading key `CASE WHEN v IS NULL THEN 1 ELSE 0 END` (MySQL, MariaDB, SQL Server), with the key parenthesized when it has `OR`, `AND`, `NOT` or a comparison (`(a OR b) IS NULL`). A position or alias names the select-list expression |
| Explicit `NULLS FIRST` / `NULLS LAST` to MySQL, MariaDB, SQL Server | Those reject the clause | Dropped where it is the target's default, else the `CASE` key |
| `SELECT DISTINCT` or a set operation sorted with a `CASE` key | SQL Server sorts these only by select-list items (Msg 145, 104); MySQL a `SELECT DISTINCT` only by selected columns (error 3065) | `SELECT * FROM (...) ordered ORDER BY ...`, each key spelled as the result column it sorts (`t.a` becomes `a`, or the column's alias; a key repeating an already sorted column is dropped) |
| `date + n`, `date - n`, `date - date` (PostgreSQL, Oracle, Snowflake, Redshift, ClickHouse, BigQuery source) when the tree proves a `DATE` and a whole number | MySQL and MariaDB return a number (`DATE '2026-12-31' + 1` is `20261232`), SQLite the year plus 1, SQL Server rejects it | SQL Server `DATEADD(day, n, d)` / `DATEDIFF(day, b, a)`; MySQL, MariaDB `DATE_ADD` / `DATE_SUB(d, INTERVAL n DAY)` / `DATEDIFF(a, b)`; SQLite `DATE(d, '+n days')` / `CAST(JULIANDAY(a) - JULIANDAY(b) AS INTEGER)`. Oracle and ClickHouse add days already |
| `date + column` of unknown type to those targets | The column could be an interval or a decimal | Refused: cast the operand to `INTEGER` |
| `x + n`, `x - n`, `a - b` where the tree shows an operand to be a date or time it cannot rewrite (a `TIMESTAMP` or Oracle `DATE` cast, `now()`, `TO_DATE(...)`, ClickHouse `toDate(...)`, `MAX` / `COALESCE` / `CASE` of those) from those sources to MySQL, MariaDB, SQLite | The source does date arithmetic; these targets return a number | Refused. Write `CAST(d AS DATE) + 1`, which is rewritten. A column, parameter or other call of unknown type is copied (see below) |
| `ORDER BY` / `LIMIT` after a set operation to ClickHouse | ClickHouse applies them to the last `SELECT` only | `SELECT * FROM (<set operation>) ordered ORDER BY ... LIMIT ...`, each key (positions too) spelled as the result column it sorts |
| ClickHouse `... UNION ALL SELECT ... ORDER BY x LIMIT n` to other targets | Same: the clauses sort and limit the last `SELECT` | The last `SELECT` as an operand with its own clauses: `... UNION ALL (SELECT ... ORDER BY x LIMIT n)` |
| A set operation with `ORDER BY` and a row limit in a derived table, CTE or subquery, to and from SQL Server | SQL Server applies them to the last `SELECT` there (at the top level and in `INSERT ... SELECT`, to the whole result) | To SQL Server: `SELECT TOP n * FROM (<set operation>) ordered ORDER BY ...`. From SQL Server: the last `SELECT` as an operand with its own clauses |
| An operand with its own `ORDER BY` or row limit, `(SELECT ... ORDER BY x LIMIT n)`, to SQL Server, SQLite, Redshift, Oracle | SQL Server and Redshift reject the clauses there, SQLite any parenthesized operand, Oracle an `ORDER BY` without `FETCH` | `SELECT * FROM (SELECT TOP n ... ORDER BY x) operand` (SQL Server names an unnamed column of a later operand `c2`; an unnamed column of the first operand is refused); SQLite writes every parenthesized operand this way. An `ORDER BY` without a row limit orders nothing the set operation keeps and is dropped there |
| `UNION DISTINCT` (and `INTERSECT`, `EXCEPT`) | SQL Server and SQLite reject the word `DISTINCT` there; BigQuery and ClickHouse reject a bare `UNION` | `UNION` for SQL Server and SQLite, `UNION DISTINCT` for BigQuery and ClickHouse |
| A bare `INTERSECT` / `EXCEPT` to and from ClickHouse | ClickHouse reads it as `INTERSECT ALL` / `EXCEPT ALL` (`(1, 1, 2) INTERSECT (1, 1)` is 2 rows there, 1 on PostgreSQL) | To ClickHouse `INTERSECT DISTINCT` / `EXCEPT DISTINCT`. From ClickHouse `INTERSECT ALL` / `EXCEPT ALL` for PostgreSQL, MySQL, MariaDB, Oracle; refused for SQL Server, SQLite, Snowflake, BigQuery, Redshift, which have no `ALL` form |
| `LAG(v)`, `LAG(v, n)`, `LEAD(...)` to ClickHouse | Past the partition edge ClickHouse returns the type's default (`0`, `''`), the others NULL | `LAG(v, 1, NULL)`, `LEAD(v, n, NULL)` |
| `LAG(v, n, d)`, `LEAD(v, n, d)` to MariaDB, Redshift | Their `LAG` / `LEAD` take no default argument (MariaDB 11.8: ER 1064) | A `NULL` default, the value past the window edge anyway, is dropped: `LAG(v, n)`. Any other default is refused: `COALESCE(LAG(v, n), d)` also replaces a NULL that the row read holds |
| `ROLLUP`, `CUBE`, `GROUPING SETS`, `WITH ROLLUP` / `WITH CUBE` to ClickHouse | In a subtotal row ClickHouse fills the left-out grouping columns with the type's default (`0`, `''`), the others with NULL | `SETTINGS group_by_use_nulls = 1` on the outermost `SELECT` (on the `INSERT` of `INSERT ... SELECT`), which ClickHouse applies to the whole query |
| `ORDER BY NULL` | Sorts nothing; MySQL, MariaDB, SQLite, Oracle, ClickHouse accept it, PostgreSQL ("non-integer constant in ORDER BY") and SQL Server (Msg 408) reject it | The `NULL` key is dropped from a query or set-operation `ORDER BY` (the `ORDER BY` too when nothing is left); in a window it is kept, without a `NULLS` clause |
| `ORDER BY RAND()`, `NOW()` and other calls without arguments that never return NULL | NULL placement cannot change the order | Copied without a `NULLS` clause or `CASE` key |
| A repeated sort key, `ORDER BY a, t.a DESC`, `ORDER BY x, 1` for `a AS x`, to SQL Server | SQL Server rejects it in a query `ORDER BY` (Msg 169); every engine sorts by the first occurrence only | Later repeats dropped from every `ORDER BY` (query, window, `WITHIN GROUP`). A name matches without case, except from ClickHouse |
| `CURRENT_DATE` to Oracle | Oracle's carries the time of day | `TRUNC(CURRENT_DATE)` |
| Oracle `CURRENT_DATE` to PostgreSQL, MySQL, MariaDB, Snowflake, ClickHouse | It is the date and time in the session time zone | `CURRENT_TIMESTAMP`. Refused, like `SYSDATE`, in date arithmetic, in `ROUND` and in `TRUNC` to a unit other than the day. BigQuery, Redshift and generic, which have no support table, get it copied unchanged |
| Oracle `TRUNC(CURRENT_DATE)`, `TRUNC(CURRENT_DATE, 'DD')` (`'DDD'`, `'J'`) | Today in the session time zone | `CURRENT_DATE` (PostgreSQL, Snowflake, ClickHouse, Redshift, BigQuery), `CURDATE()` (MySQL, MariaDB), which follow the session time zone too. Refused for SQL Server, which has no session time zone (`GETDATE()` is the server's local time), and SQLite, whose `'now'` is UTC; Oracle `CURRENT_DATE` itself is refused there too. `TRUNC(SYSDATE)` is refused everywhere: `SYSDATE` is in the Oracle server's operating-system time zone |
| `STRING_AGG(x, s ORDER BY k)`, `STRING_AGG(x, s) WITHIN GROUP (ORDER BY k)`, `GROUP_CONCAT(x ORDER BY k SEPARATOR 's')`, SQLite `group_concat(x, 's' ORDER BY k)` | PostgreSQL, BigQuery and SQLite 3.44+ order inside the arguments, SQL Server in `WITHIN GROUP`, MySQL and MariaDB before `SEPARATOR`; MySQL reads `GROUP_CONCAT(x, 's')` as the concatenation of `x` and `'s'` | The target's form, NULL-ordering keys included: `WITHIN GROUP` for SQL Server, in the arguments for PostgreSQL, BigQuery and SQLite, `SEPARATOR 's'` for MySQL and MariaDB. Refused: `STRING_AGG(DISTINCT ...)` to SQL Server; `ORDER BY` inside any aggregate call to ClickHouse; MySQL `GROUP_CONCAT` of several expressions, or `DISTINCT` with a separator other than `','`, to SQLite; a SQLite separator that is not a string literal to MySQL and MariaDB |
| MySQL, MariaDB, ClickHouse `a DIV b` | Truncating division; the others lack `DIV` | PostgreSQL, BigQuery `DIV(a, b)`; SQL Server `a / b` for whole numbers, else `CAST(a / b AS BIGINT)`; Oracle, Snowflake, Redshift `TRUNC(a / b)`; SQLite `CAST(a / b AS INTEGER)` |
| `7 / 2` with whole-number operands (literals, integer casts) from PostgreSQL, SQL Server, SQLite, Redshift | `3` there, `3.5` on MySQL, MariaDB, Oracle, ClickHouse, Snowflake, BigQuery | MySQL, MariaDB, ClickHouse `7 DIV 2`; Oracle, Snowflake `TRUNC(7 / 2)`; BigQuery `DIV(7, 2)` |
| `7 / 2` with whole-number operands from MySQL, MariaDB, Oracle, ClickHouse, Snowflake, BigQuery | `3.5` there, `3` on PostgreSQL, SQL Server, SQLite, Redshift | PostgreSQL, SQL Server, SQLite, Redshift `7 * 1.0 / 2` (the result has the target's number of decimal places) |
| `CAST(x AS type)` to MySQL, MariaDB | MySQL 8.4 rejects `INT`, `BIGINT`, `VARCHAR(n)`, `TEXT`, `NUMERIC`, `TIMESTAMP`, `BOOLEAN`; MariaDB 11.8 accepts `INT` and `VARCHAR(n)` but not the others | `SIGNED` / `UNSIGNED`, `CHAR(n)` / `CHAR`, `DECIMAL(p,s)`, `FLOAT` / `DOUBLE` by the source's width, `DATETIME(6)`. A bare `NUMERIC` / `DECIMAL` gets the source's default precision (MySQL, MariaDB `(10,0)`; SQL Server, Redshift `(18,0)`; Oracle, Snowflake `(38,0)`; BigQuery `(38,9)`; ClickHouse `(10,0)`). Refused: `BOOLEAN`, time-zone-aware types, `JSON` to MariaDB, SQL Server `TIMESTAMP` (a row version), a bare `NUMERIC` / `DECIMAL` / `NUMBER` that keeps every digit (PostgreSQL `NUMERIC`, Oracle `NUMBER`, a generic `DECIMAL`), and SQLite `NUMERIC` / `DECIMAL` with or without a precision, which SQLite ignores (`CAST(1.555 AS DECIMAL(10,2))` is `1.555`) |
| `CAST(3.7 AS INT)` from SQL Server, ClickHouse, SQLite; ClickHouse `CAST(1.555 AS Decimal(10, 2))` | These truncate (`3`, `-3` for `-3.5`, `1.55`); MySQL and MariaDB round (`4`, `-4`, `1.56`) | `CAST(TRUNCATE(x, 0) AS SIGNED)`, `CAST(TRUNCATE(x, 2) AS DECIMAL(10,2))`; an integer literal or integer cast operand is left as is |
| `ISNULL(a OR b)` (MySQL, MariaDB, ClickHouse) to SQLite | `a OR b IS NULL` tests `b` alone | `(a OR b) IS NULL`: an argument with `AND`, `OR`, `NOT`, a comparison or a predicate is parenthesized, as is a ClickHouse alias substituted under an operator |
| `UPDATE t ... FROM t o` between SQL Server and another engine, and SQL Server `DELETE t FROM ...` | SQL Server reads the single `FROM` reference to the target as the row being updated; the others join a second copy and update every row | Refused (`DELETE t FROM ...` is kept for MySQL and MariaDB, which read it the same way). Name the target once, or use `WHERE EXISTS (...)` |
| `UPDATE t SET a = b, b = a` between MySQL or MariaDB and another engine | MySQL and MariaDB assign from left to right (without MariaDB's `SIMULTANEOUS_ASSIGNMENT` mode); the others read the old row | Refused when a value reads a column assigned earlier in the list |
| `REGEXP_REPLACE(s, p, r)` | PostgreSQL replaces the first match, MySQL, MariaDB, Oracle, Snowflake, Redshift, BigQuery, SQL Server and ClickHouse every match | To PostgreSQL the `g` flag. From PostgreSQL without `g`: occurrence `1, 1` for MySQL, Oracle, Snowflake, SQL Server, `replaceRegexpOne` for ClickHouse, refused for MariaDB, Redshift, BigQuery. To MySQL, `'c'` is added when the source matches case, because MySQL's default collations ignore it; MariaDB takes no such argument, so a case-insensitive collation there still ignores case. Only the flags `g`, `i`, `c` and position 1 with occurrence 0 or 1 are translated; a replacement string whose group references read differently is refused |
| `GREATEST` / `LEAST` | PostgreSQL, Redshift, SQL Server 2022 and ClickHouse 24.12+ skip NULL arguments; MySQL, MariaDB, Oracle, Snowflake, BigQuery return NULL. SQLite has `MAX(a, b)` and `MIN(a, b)`, which return NULL | Copied, or renamed for SQLite, when every argument is shown not to be NULL (a literal, `COALESCE` with one). Else to a NULL-skipping target `CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE GREATEST(a, b) END`; to a NULL-returning one `GREATEST(COALESCE(a, b), COALESCE(b, a))`. Refused above 8 arguments, or when an argument is not a column, literal, cast, arithmetic or `COALESCE` of those |
| `CONCAT(a, b)` with a NULL | PostgreSQL, SQL Server, SQLite and Oracle read NULL as `''`; MySQL, MariaDB, Snowflake, BigQuery, Redshift and ClickHouse return NULL | To an engine that returns NULL, `CONCAT(COALESCE(a, ''), COALESCE(b, ''))`. The other way `a \|\| b`, with a cast to text when neither of the first two values is a string literal; `+` with casts for SQL Server; a `CASE` for Oracle, refused when an argument cannot be repeated |
| `CONCAT_WS` between ClickHouse or Snowflake and another engine | ClickHouse and Snowflake return NULL when a value is NULL; the others skip the value | Refused unless every value is shown not to be NULL |
| `STDDEV(x)`, `VARIANCE(x)` to MySQL, MariaDB and ClickHouse | Sample values in the other engines, population values in MySQL and MariaDB; ClickHouse has no `VARIANCE` | `STDDEV_SAMP(x)`, `VAR_SAMP(x)`. For one row Oracle's `STDDEV` returns 0 and `STDDEV_SAMP` NULL |
| `LOG` | `LOG(x)` is base 10 in PostgreSQL, Redshift and SQLite, base e in MySQL, MariaDB, SQL Server, BigQuery and ClickHouse; SQL Server and BigQuery take the base last | `LOG10(x)`, `LN(x)` or `LOG(10, x)`, with the arguments in the target's order; `LN(x) / LN(base)` for ClickHouse |
| `SUBSTR(s, n)` with a literal `n` below 1 | PostgreSQL, Redshift and SQL Server count positions before the string; the others count a negative start from the end; 0 is 1 in Oracle, Snowflake and BigQuery and gives `''` in MySQL and MariaDB | To PostgreSQL and Redshift `RIGHT(s, n)`, inside a `CASE` for a source that returns `''` when `s` is shorter; refused for SQL Server. From them, start 1 and a shorter length. A start of 0 from MySQL or MariaDB is refused |
| `SUBSTR(s, n)` with a computed `n`; a negative start further from the end than `s` is long | The same differences on the rows where `n` is below 1. For a negative start past the beginning, MySQL, MariaDB and Snowflake return `''`, Oracle NULL, BigQuery the text from position 1, SQLite and ClickHouse what is left of it | The start, and the length where it matters, inside a `CASE`: `SUBSTR(s, CASE WHEN n < 1 THEN 1 ELSE n END)`. A start that is never below 1, such as `INSTR(s, 'x') + 1`, `GREATEST(n, 1)` or a literal, is kept. Refused when the start or the string cannot be written twice (`f(n)`, `RAND()`), and from the engines that count from the end to SQL Server. A bound parameter is copied: pass a start of at least 1 |
| `SUBSTR(s, p, n)` with `n` below 0 | MySQL, MariaDB and Snowflake return `''`, Oracle NULL, SQLite the `-n` characters before `p`, ClickHouse the text without its last `-n` characters; PostgreSQL, Redshift, SQL Server and BigQuery report an error | A `CASE` around the length (and the start from SQLite) when `n` can be below 0: `SUBSTR(s, 2, CASE WHEN n < 0 THEN 0 ELSE n END)`. Kept when it never is, for example `LENGTH(s)`. Refused when `n` cannot be written twice, and from SQLite and ClickHouse when `p` can be below 1. A bound parameter is copied |
| `LEFT(s, n)`, `RIGHT(s, n)` with `n` below 0 | PostgreSQL, Redshift and ClickHouse leave out `-n` characters at the other end; MySQL, MariaDB and Snowflake return `''`; SQL Server and BigQuery report an error | A `CASE` around the length. `SUBSTR` for SQLite and Oracle, which have neither function |
| `LIKE` with a backslash in a literal pattern | The default escape character in PostgreSQL, Redshift, MySQL, MariaDB, BigQuery and ClickHouse; text in SQLite, Oracle, SQL Server and Snowflake | `ESCAPE '\'` is added, or the backslash doubled |
| Oracle and Snowflake `TRUNC(x)` to SQLite | SQLite's `TRUNC` of a date is NULL | Refused unless `x` is a number by its form, such as `a * 1.5` |
| `MD5(x)`, `SHA1(x)` between ClickHouse or BigQuery and another engine | ClickHouse and BigQuery return the bytes, the others lower-case hexadecimal text | `lower(hex(MD5(x)))`, `TO_HEX(MD5(x))`; from them `UNHEX(MD5(x))` (MySQL, MariaDB), `DECODE(MD5(x), 'hex')` (PostgreSQL), and `hex(MD5(x))` as `UPPER(MD5(x))` |
| `LENGTH(s)` between MySQL, MariaDB or ClickHouse and another engine | These three count bytes, the others characters | `OCTET_LENGTH(s)`, `LENGTHB(s)` for Oracle and `LENGTH(CAST(s AS BLOB))` for SQLite; `CHAR_LENGTH(s)` to the three. `CHAR_LENGTH` and `OCTET_LENGTH` get the target's name too |
| `SUBSTR`, `LEFT`, `RIGHT`, `LPAD`, `RPAD`, `REVERSE` and `POSITION` to ClickHouse | Count bytes there | `substringUTF8`, `leftUTF8`, `rightUTF8`, `leftPadUTF8`, `rightPadUTF8`, `reverseUTF8` and `positionUTF8`. From ClickHouse the call is kept, so a text with non-ASCII letters is cut in another place |
| `GROUP_CONCAT(DISTINCT n ORDER BY n)` to PostgreSQL | `STRING_AGG` takes text and must sort by it, so 10 comes before 2 | `ARRAY_TO_STRING(ARRAY_AGG(DISTINCT n ORDER BY n) FILTER (WHERE n IS NOT NULL), ',')`, unless the value is text by its form |
| `INSTR(s, x)` between ClickHouse and Oracle, SQLite, BigQuery | ClickHouse's ignores letter case | `position(s, x)`, refused with a start position; from ClickHouse `INSTR(LOWER(s), LOWER(x))` |
| A correlated `(SELECT COUNT(*) FROM o WHERE o.user_id = u.id)` to ClickHouse | NULL there when no row matches, 0 elsewhere | `ifNull((SELECT COUNT(*) ...), 0)`, also for `COALESCE(SUM(x), 0)`. A computation with the count is refused |
| `LEFT JOIN r ... WHERE r.col IS NULL` to ClickHouse | ClickHouse fills unmatched rows with type defaults unless `join_use_nulls = 1` | Refused: write the ClickHouse query with `SETTINGS join_use_nulls = 1` |

#### Common forms

These have an exact form in the other engines and are written in it. A use
without one is refused, and the error's `Hint` says what to change.

| Source | Written as |
|---|---|
| Date shifts: `DATE_ADD`, `DATEADD`, `d + INTERVAL ...`, `addDays()`, `date(d, '+1 day')`, `ADD_MONTHS` from the start of a month | The target's own shift. A month shift to SQLite, Oracle or from Oracle is written only from the start of a month, because the engines treat its last days differently |
| `DATEDIFF`, `dateDiff` | The target's difference with the source's rule: SQL Server, Snowflake and ClickHouse count the boundaries passed, MySQL and MariaDB calendar days |
| `DATE_TRUNC`, `TRUNC(d, 'MM')`, `toStartOfMonth()`, `toMonday()`, `date(d, 'start of month')` | The target's truncation, or an equal expression for MySQL, MariaDB, SQLite and SQL Server |
| `DATE_FORMAT`, `TO_CHAR`, `strftime`, `formatDateTime`, `CONVERT` with styles 23, 112, 120, 121 and 126 | The target's format codes. A code without an equal one is refused |
| `EXTRACT`, `DATEPART`, `YEAR()`, `DAYOFWEEK()`, `WEEKDAY()`, `toYear()` | The target's field, with the source's first day of the week and rule for week numbers. MySQL `WEEK(d)` without a mode and `EXTRACT(WEEK ...)` are refused outside MySQL and MariaDB; `WEEK(d, 3)` is the ISO week. PostgreSQL fields such as `CENTURY`, `JULIAN` and `TIMEZONE` are refused |
| `UTC_TIMESTAMP()`, `UTC_DATE()`, `UTC_TIME()`, `GETUTCDATE()`, `SYSUTCDATETIME()`, `SYS_EXTRACT_UTC(SYSTIMESTAMP)`, `NOW(n)` | The target's current time in UTC, or current time with that precision |
| `STRING_AGG`, `GROUP_CONCAT`, `LISTAGG`, `groupConcat` | The target's text aggregate with its order, separator and window |
| `MEDIAN(x)` to PostgreSQL | `PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x)`, a `DOUBLE PRECISION` value. Refused with `OVER` or `DISTINCT`, and for MySQL, SQLite, SQL Server and BigQuery |
| `LAST_DAY(d)` of MySQL, MariaDB, Snowflake, Redshift and ClickHouse | `CAST(DATE_TRUNC('month', d) + INTERVAL '1 month' - INTERVAL '1 day' AS DATE)` (PostgreSQL), `DATE(d, 'start of month', '+1 month', '-1 day')` (SQLite), `EOMONTH(d)` (SQL Server), `TRUNC(LAST_DAY(d))` (Oracle, which keeps the time) |
| `QUALIFY`, `DISTINCT ON`, `LIMIT n BY` | A window function in a subquery for a target without the clause. `SELECT *` is refused, because the subquery would show the helper column |
| `TOP n WITH TIES`, `FETCH ... WITH TIES`, `TOP n PERCENT`, `FETCH ... PERCENT` | The target's clause, else a filter on `RANK()` or `ROW_NUMBER()`. The columns must be listed and the query sorted |
| `ROWNUM <= n`, the three-level Oracle paging query | `LIMIT`, `TOP` or `FETCH`, or `ROW_NUMBER()` |
| `CROSS APPLY`, `OUTER APPLY`, `LATERAL` | Each other, where the target has either |
| Oracle `(+)` | `LEFT JOIN` or `RIGHT JOIN` |
| `generate_series(1, n)`, `numbers(n)`, `TABLE(GENERATOR(ROWCOUNT => n))` | The target's row generator, or a recursive query |
| `1 << n`, `~1` and other bit operators to ClickHouse | `bitShiftLeft(toInt32(1), n)`: ClickHouse computes in the width of the operand, 8 bits for a small literal. `toInt64` or, from MySQL and MariaDB, `toUInt64` for sources that compute in 64 bits |
| `a <=> b`, `IS NOT DISTINCT FROM`, SQLite `a IS b`, `XOR`, `==`, `!a` | The target's operator or an equal condition |
| `= ANY(ARRAY[...])` and `<> ALL(ARRAY[...])` | `IN (...)` and `NOT IN (...)` |
| `NEXTVAL('s')`, `s.NEXTVAL`, `NEXT VALUE FOR s` | Each other, for the targets with sequences |
| `UPDATE` and `DELETE` with a join, `ORDER BY`, `LIMIT` or `TOP` | The target's joined write, or a condition on the table's row identifier (`tableoid` and `ctid` for PostgreSQL, `_rowid_` for SQLite, `ROWID` for Oracle) |
| `SELECT ... INTO t` | `CREATE TABLE t AS SELECT ...`, except for Oracle |
| `DECODE`, `NVL2`, `DIV0`, `CHARINDEX`, `NEWID()`, SQLite `max(a, b)`, `countIf` | `CASE` or the target's function |
| MySQL, MariaDB `CAST(x AS CHAR)` | `TEXT`, `NVARCHAR(MAX)` or, for Oracle, `VARCHAR2(4000)`, which does not hold a longer text |
| `N'...'` | `'...'`, except between SQL Server and Oracle |
| ClickHouse `FORMAT`, `GLOBAL`, `PREWHERE` and settings that only steer execution, such as `max_threads` | Left out, `PREWHERE` as a `WHERE` condition. A setting that can change the rows is refused |
| ClickHouse `WITH 3 AS k`, `LEFT SEMI JOIN`, `LEFT ANTI JOIN`, `any()` in a grouped query | The value itself, `EXISTS`, `NOT EXISTS`, `MIN()` or `ANY_VALUE()` |
| Hints that only steer the plan: `NOLOCK`, `RECOMPILE`, `STRAIGHT_JOIN`, `USE INDEX` | Left out |

The forms were compared on PostgreSQL 17, MySQL 8.4, MariaDB 11, ClickHouse 26.12
and SQLite. Output for SQL Server, Oracle, Snowflake, BigQuery and Redshift
follows the vendors' documentation and was not run.

#### Data types that change meaning

Column types (`CREATE TABLE`, `ALTER TABLE`) and `CAST` / `::` targets whose
name means something else in the target are rewritten or refused.

| Source type | Difference | `transpile` writes |
|---|---|---|
| A `CAST` to a date or time type to SQLite | `CAST('2024-01-01' AS date)` is the number `2024` there | `DATE(x)`; `TIME(x)` / `DATETIME(x)` for an ISO 8601 literal without fractional seconds or offset, `CURRENT_DATE` / `CURRENT_TIMESTAMP`, an Oracle `DATE` cast or a ClickHouse `DateTime` cast. `DATE(x)` of a column assumes ISO 8601 text without a UTC offset ([SQLite converts an offset to UTC](https://www.sqlite.org/lang_datefunc.html)). Refused: any other `TIME` / `TIMESTAMP` / `DATETIME` operand (`datetime()` drops fractional seconds), time-zone-aware types, a literal that is not ISO 8601 |
| `TIMESTAMP` to SQL Server | It is [`rowversion`](https://learn.microsoft.com/en-us/sql/t-sql/data-types/rowversion-transact-sql) there | `DATETIME2(p)`; without a precision `(6)` from PostgreSQL, Oracle, Redshift and generic, `(0)` from MySQL, MariaDB and ClickHouse, `DATETIME2` from SQLite. `TIMESTAMP WITH TIME ZONE` (and BigQuery `TIMESTAMP`) columns become `DATETIMEOFFSET(p)`; a cast to it only of a literal that ends in an offset. Refused: a precision above 7, and Snowflake `TIMESTAMP` without one ([default 9](https://docs.snowflake.com/en/sql-reference/data-types-datetime)) |
| `BOOLEAN`, MySQL `TINYINT(1)`, SQL Server `BIT` | SQL Server has `BIT`, Oracle before 23ai no boolean; PostgreSQL, Redshift and Snowflake do not read a default of `0` or `1` | `BIT`, `NUMBER(1)`, `BOOLEAN DEFAULT TRUE`. A cast to `BOOLEAN` to Oracle is refused. MySQL `TINYINT` without `(1)` is a number: `SMALLINT` for PostgreSQL. Queries are not adapted to the type: PostgreSQL rejects `WHERE ok = 1` and `INSERT ... VALUES (1)` for a `BOOLEAN` column, so write `TRUE` there |
| PostgreSQL `SERIAL`, `BIGSERIAL`, `SMALLSERIAL` | The others have identity columns | `INT IDENTITY(1,1)` (SQL Server, Snowflake), `INT GENERATED BY DEFAULT AS IDENTITY (1,1)` (Redshift, which rejects explicit values for a plain `IDENTITY` column), `NUMBER(10) GENERATED BY DEFAULT AS IDENTITY` (Oracle), `AUTO_INCREMENT` (MySQL, MariaDB), `INTEGER` (SQLite); refused for ClickHouse and BigQuery |
| MySQL and MariaDB `SERIAL` | It is `BIGINT UNSIGNED NOT NULL AUTO_INCREMENT UNIQUE`; in PostgreSQL it holds 2^31 - 1 keys and is not unique | `BIGSERIAL UNIQUE` (PostgreSQL), `INTEGER PRIMARY KEY AUTOINCREMENT` for a primary key (SQLite); refused for the others, with the form to write |
| An auto-increment column of more than 32 bits to PostgreSQL: `BIGINT`, `INT UNSIGNED`, `DECIMAL(18,0) IDENTITY`, Oracle `NUMBER ... AS IDENTITY` | `SERIAL` holds 2^31 - 1 keys, and an identity column must have an integer type | `BIGSERIAL`; `BIGINT GENERATED ... AS IDENTITY` from Oracle. MySQL `BIGINT UNSIGNED` has twice that range |
| A fraction as the default of a whole-number column: `n INT DEFAULT (5/2)` from MySQL or MariaDB | They store 3; SQLite stores 2.5, SQL Server and ClickHouse 2 | `ROUND(...)` around the value; refused for ClickHouse |
| Types BigQuery, Redshift or Snowflake lacks: MySQL `UNSIGNED` and `AUTO_INCREMENT`, SQL Server `DATETIME2`, and the rest | Each has its own short list: [BigQuery](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/data-types), [Redshift](https://docs.aws.amazon.com/redshift/latest/dg/c_Supported_data_types.html), [Snowflake](https://docs.snowflake.com/en/sql-reference/intro-summary-data-types) | See [Types for BigQuery, Redshift and Snowflake](#types-for-bigquery-redshift-and-snowflake) |
| `MONEY`, `SMALLMONEY` | Only SQL Server and PostgreSQL have it | `DECIMAL(19,4)` and `DECIMAL(10,4)` from SQL Server, `DECIMAL(19,2)` from PostgreSQL; kept for SQLite |
| SQL Server `DATETIME2`, `DATETIME`; PostgreSQL and Oracle `TIMESTAMP` columns to MySQL, MariaDB, ClickHouse | Without a precision these keep whole seconds | `DATETIME(6)`, `DATETIME(3)`; `DateTime64(7)`, `DateTime64(3)`, `DateTime64(6)`. A default of the current time gets the same precision for MySQL and MariaDB |
| SQL Server `TIMESTAMP` / `ROWVERSION` | A row version, not a date | Refused for every other target |
| Oracle `DATE` | [Holds a time to the second](https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Data-Types.html) | See the table below. `+` / `-` on a cast to it is refused (Oracle counts days). PostgreSQL `DATE` to Oracle stays `DATE` |
| `NUMERIC` / `DECIMAL` / `NUMBER` without a precision | [PostgreSQL](https://www.postgresql.org/docs/17/datatype-numeric.html) `NUMERIC`, Oracle `NUMBER`, SQLite and generic keep every digit; [MySQL](https://dev.mysql.com/doc/refman/8.4/en/fixed-point-types.html) and [ClickHouse](https://clickhouse.com/docs/sql-reference/data-types/decimal) default to `(10,0)`, [SQL Server](https://learn.microsoft.com/en-us/sql/t-sql/data-types/decimal-and-numeric-transact-sql) and [Redshift](https://docs.aws.amazon.com/redshift/latest/dg/r_Numeric_types201.html) to `(18,0)`, [Snowflake](https://docs.snowflake.com/en/sql-reference/data-types-numeric) and Oracle `NUMERIC` / `DECIMAL` to `(38,0)`, [BigQuery](https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/data-types) to `(38,9)` | See the table below. A cast of a whole number (a literal or an integer cast) gets `(38,0)` |

| Target | Oracle `DATE` | Bare type that keeps every digit | Bare type with a source default, e.g. MySQL `DECIMAL` |
|---|---|---|---|
| PostgreSQL | `TIMESTAMP(0)` | kept (`NUMBER` becomes `NUMERIC`) | `DECIMAL(10,0)` |
| MySQL | `DATETIME` | refused | `DECIMAL(10,0)`, kept from MariaDB and ClickHouse |
| MariaDB | `DATETIME` | refused | `DECIMAL(10,0)`, kept from MySQL and ClickHouse |
| SQLite | `DATETIME` | kept | kept (SQLite ignores the precision) |
| SQL Server | `DATETIME2(0)` | refused | `DECIMAL(10,0)`, kept from Redshift |
| Oracle | unchanged | `NUMBER` | `NUMBER(10,0)` |
| Snowflake | `TIMESTAMP_NTZ(0)` | refused | `DECIMAL(10,0)`, kept from Oracle |
| ClickHouse | `DateTime64(0)` | refused | `DECIMAL(10,0)`, kept from MySQL and MariaDB |
| BigQuery | `DATETIME` | refused | `DECIMAL(10,0)`; `(38,0)` as `BIGNUMERIC(38,0)` |
| Redshift | `TIMESTAMP` | refused | `DECIMAL(10,0)`, kept from SQL Server |
| generic | `TIMESTAMP(0)` | kept | kept |

```bash
gosqlx transpile --from postgres --to sqlserver "SELECT a FROM t ORDER BY a LIMIT 5"
# SELECT TOP 5 a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a

gosqlx transpile --from postgres --to mysql "SELECT CURRENT_DATE + 1, CAST(n AS INT) FROM t"
# SELECT DATE_ADD(CURRENT_DATE, INTERVAL 1 DAY), CAST(n AS SIGNED) FROM t
```

##### Upserts

| Source | Target | `transpile` writes |
|---|---|---|
| `ON CONFLICT (k) DO UPDATE SET a = EXCLUDED.a` | MySQL, MariaDB | `ON DUPLICATE KEY UPDATE a = VALUES(a)`, in an order where no value reads a column assigned before it; `WHERE c` as `a = CASE WHEN c THEN VALUES(a) ELSE a END` |
| `ON CONFLICT DO NOTHING` | MySQL, MariaDB | `ON DUPLICATE KEY UPDATE k = t.k`, which leaves the row as it is |
| `ON CONFLICT (k) ...` | SQL Server, Oracle, Snowflake, BigQuery | `MERGE INTO t USING (SELECT 1 AS k, 2 AS a) excluded ON t.k = excluded.k WHEN MATCHED THEN UPDATE ... WHEN NOT MATCHED THEN INSERT ...`, with `WITH (HOLDLOCK)` for SQL Server |
| `ON DUPLICATE KEY UPDATE` | SQLite | `ON CONFLICT DO UPDATE`, which also reacts to every unique key (SQLite 3.35 and later) |
| `ON DUPLICATE KEY UPDATE` | PostgreSQL, SQL Server, Oracle, Snowflake, BigQuery | `ON CONFLICT (k) DO UPDATE` or `MERGE`, when the script's `CREATE TABLE` shows one unique key that the insert can meet; otherwise refused |

- `ON DUPLICATE KEY UPDATE` updates the row for a clash with any unique key,
  where `ON CONFLICT (k)` reports an error for the other keys. It is refused
  when the script's `CREATE TABLE` shows another key the insert can meet.
- An insert whose rows may repeat a key is refused where the engines store
  different rows. Distinct literal keys and a `SELECT` grouped by the key are
  accepted. PostgreSQL reports an error for a repeated key, and so do SQL Server
  and Oracle.
- In Oracle and Snowflake, two sessions that insert the same new key at the same
  time can both take the `NOT MATCHED` branch. Oracle then reports the unique
  key; Snowflake does not enforce one.
- The statements were run on PostgreSQL 17, MySQL 8.4, MariaDB 11.8 and SQLite;
  the `MERGE` form ran on PostgreSQL 17 only.

##### Types for BigQuery, Redshift and Snowflake

The target type holds every value of the source type. These outputs follow the
vendors' type lists; they were not run on the three warehouses.

| Source type | BigQuery | Redshift | Snowflake |
|---|---|---|---|
| MySQL `TINYINT`, `SMALLINT`, `INT` `UNSIGNED` | `INT64` | the next wider type: `SMALLINT`, `INT`, `BIGINT` | as Redshift |
| MySQL `BIGINT UNSIGNED`, ClickHouse `UInt64` | `NUMERIC(20,0)` | `DECIMAL(20,0)` | `DECIMAL(20,0)` |
| `AUTO_INCREMENT`, `IDENTITY`, `GENERATED ... AS IDENTITY` | refused | `GENERATED BY DEFAULT AS IDENTITY (1,1)` on `INT` or `BIGINT` | `IDENTITY(1,1)` |
| SQL Server `DATETIME2(n)`, `DATETIME`, MySQL `DATETIME(n)` | `DATETIME` | `TIMESTAMP` | `TIMESTAMP_NTZ` |
| `TIMESTAMPTZ`, `DATETIMEOFFSET` | `TIMESTAMP` | `TIMESTAMPTZ` | `TIMESTAMPTZ`, `TIMESTAMP_TZ` |
| Text without a length (`TEXT`, `LONGTEXT`, `CLOB`, `NVARCHAR(MAX)`) | `STRING` | `VARCHAR(MAX)`: `TEXT` is `VARCHAR(256)` there | `VARCHAR` |
| `BLOB`, `BYTEA`, `RAW`, `IMAGE` | `BYTES` | `VARBYTE(16777216)` | `BINARY` |
| `JSON`, `JSONB` columns | `JSON` | `SUPER` | `VARIANT` |
| `UUID`, `UNIQUEIDENTIFIER` | `STRING(36)` | `VARCHAR(36)` | `UUID` |
| `DECIMAL(p,s)` | `NUMERIC`, or `BIGNUMERIC` past 29 integer or 9 decimal digits | refused above 38 digits | refused above 38 digits |
| `ENUM`, `SET`, `ZEROFILL`, arrays, `INET`, `XML`, a cast to `UNSIGNED` or `JSON` | refused with a hint | refused | refused |

- An unsigned column no longer rejects negative numbers: none of the three
  enforces a `CHECK`.
- Redshift counts the length of `VARCHAR(n)` in bytes, so a text with non-ASCII
  characters may need a larger `n`.
- BigQuery takes a length or scale on a column only. `CAST(x AS VARCHAR(10))`
  becomes `LEFT(CAST(x AS STRING), 10)` and `CAST(x AS NUMERIC(10,2))` becomes
  `ROUND(CAST(x AS NUMERIC), 2)`.
- `TIMESTAMP` from PostgreSQL and Oracle keeps its name for BigQuery, where it
  is a point in time read as UTC. Write `DATETIME` for a wall-clock time.

A sort key that cannot be resolved is refused rather than guessed: a position
over `*`; an unnamed or repeated column of a set operation that needs a `CASE`
key; a `SELECT DISTINCT` sorted as a derived table (SQL Server, or an
expression key for MySQL) whose select list has an unnamed expression, such as
`SELECT DISTINCT a + 1 FROM t ORDER BY a + 1` (name it: `a + 1 AS b`); and a
key that names no column of the derived table.

#### Translating with a schema

`a / b` drops the fraction in PostgreSQL and keeps it in MySQL when both columns
are integers. Without column types `transpile` can only rewrite a division whose
operands show their type, so `a / b` is copied. `--schema` gives it the types:
a SQL file in the source dialect with the `CREATE TABLE` statements, for example
a schema dump. `ALTER TABLE`, `DROP TABLE`, renames, `CREATE VIEW` and
`CREATE UNIQUE INDEX` in the file are read too. The output of `pg_dump`, with or
without its data, works as it is. `public.nums` and `nums` are the same table, as
are `dbo.nums` in SQL Server and `main.nums` in SQLite. A table of any other
schema matches only a query that names the schema, such as `sales.nums`. A file without a
`CREATE TABLE` or `CREATE VIEW` statement is an error.
With the flag, so are the tables that the translated script creates itself.

```bash
echo "CREATE TABLE nums (a INT, b INT)" > schema.sql

gosqlx transpile --schema schema.sql --from postgres --to mysql "SELECT a / b FROM nums"
# SELECT a DIV b FROM nums

gosqlx transpile --schema schema.sql --from mysql --to postgres "SELECT a / b FROM nums"
# SELECT a * 1.0 / b FROM nums
```

In Go, pass the same text to `gosqlx.TranspileWithOptions` as
`gosqlx.TranspileOptions{Schema: schema}`. The schema changes these translations:

- **Division of integers**, also through joins, derived tables, CTEs and
  aggregates such as `SUM(qty) / COUNT(*)`.
- **Division of decimals.** ClickHouse cuts the result to the scale of the
  dividend, and SQLite stores `10.00` in a `NUMERIC` column as an integer, so
  `10.00 / 4` is 2 there. Both targets get `amount * 1.0 / n`. The same division
  from ClickHouse or SQLite to another engine is refused.
- **Dates**: `d + 7`, `d - 1` and `d1 - d2` on `DATE` columns become
  `DATE_ADD`, `DATEADD`, `DATEDIFF` and the like. MySQL and MariaDB read a date
  in arithmetic as a number, so that is refused for other targets. The
  difference of two timestamps is an interval in PostgreSQL, Redshift and Oracle,
  and is refused for the engines that would return a number.
- **Casts to an integer.** SQL Server, SQLite and ClickHouse cut the fraction off
  and the others round, so `CAST(price AS INT)` gets a `TRUNC` or a `ROUND`.
- **Upserts**: `ON DUPLICATE KEY UPDATE` and `ON CONFLICT` without a target use
  the primary and unique keys of the table.

A column that the schema does not list, or whose type is not known, is treated
as it is without a schema. The declared type is trusted: a SQLite `INT` column can
hold `7.5`, and such a row then gives a different result. In SQLite the same
holds for a value that mixes whole numbers and floats, such as
`CASE WHEN a > 1 THEN qty ELSE weight END`.
Division was compared on PostgreSQL 17, MySQL 8.4, MariaDB 11, ClickHouse and
SQLite. SQL Server, Oracle, Snowflake, BigQuery and Redshift output follows
their documentation and was not run.

#### Semantic differences transpile does not translate

The constructs below are copied unchanged, apart from the syntax rewrites
noted, because the tree cannot tell what they mean or the targets have no
exact equivalent. The engines return different results for them. Write the
portable form yourself before you transpile. Each row was run on the engines
listed under [Semantic rewrites](#semantic-rewrites).

**`ROLLUP` from ClickHouse, and its `LAG` / `LEAD`.** ClickHouse returns the
column type's default (`0`, `''`) where the other engines return NULL: for
`LAG` / `LEAD` past the window edge and for the left-out grouping columns of a
`ROLLUP`, `CUBE` or `GROUPING SETS` subtotal row (unless
`group_by_use_nulls = 1` is set). For a `Nullable` column the default is NULL.
The tree does not know a column's type, so the default cannot be written for
another target. `ROLLUP`, `CUBE` and `GROUPING SETS` are copied. `lag` /
`lead` without a default value are refused for every other target, and so are
`lagInFrame` / `leadInFrame`, which only ClickHouse has and which read only
rows inside the window frame; `lag` / `lead` with an explicit default are
copied. To ClickHouse, both are rewritten (see above).

| `t(id, v)` = (1, 10), (2, 20), (3, 30), `v INT NOT NULL` | `LAG(v)` at id 1 | `LEAD(v)` at id 3 |
|---|---|---|
| PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite | NULL | NULL |
| ClickHouse (`v Int32`) | `0` | `0` |
| ClickHouse with `LAG(v, 1, NULL)` / `LEAD(v, 1, NULL)` or a `Nullable(Int32)` column | NULL | NULL |

Portable form from ClickHouse: pass the default explicitly, `LAG(v, 1, 0)` for a
column that is not `Nullable`, `LAG(v, 1, NULL)` for one that is. MariaDB's
`LAG` / `LEAD` take no default argument (`LAG(expr[, offset])`), so for a
MariaDB target write `COALESCE(LAG(v), 0)` for a column that is not
`Nullable` (it cannot hold a NULL that `COALESCE` would also replace) and
plain `LAG(v)` for one that is.

**A date column plus a number.** `d + 1` adds a day on PostgreSQL, Oracle,
Snowflake, Redshift, ClickHouse and BigQuery when `d` is a `DATE`, and gives a
number on MySQL and MariaDB (`20261232`) and SQLite (`2027`). The tree does
not know a column's type, so `d + 1`, `MAX(d) - 1` or `d2 - d1` over columns
is copied as written, like any other column arithmetic. Portable form: write
`CAST(d AS DATE) + 1`, which `transpile` rewrites to the target's date
function.

**Other differences.**

| Construct | Results by engine | Portable form |
|---|---|---|
| Division `a / b` of columns | Truncates for integer columns on PostgreSQL, SQL Server, SQLite, Redshift (`3`); divides exactly on MySQL, MariaDB, Oracle, ClickHouse, Snowflake, BigQuery (`3.5`). The tree does not know a column's type, so only whole-number literals and casts are rewritten | `CAST(a AS INT) / CAST(b AS INT)` for truncation, `a * 1.0 / b` for exact division |
| `CAST(x AS INT)` of a fraction between other pairs | Rounds on PostgreSQL (half away from zero for `numeric`, half to even for `float8`: `2.5` gives `2`), Oracle, MySQL, MariaDB (`3.7` gives `4`); truncates on SQL Server, ClickHouse, SQLite (`3`). A cast whose operand shows a fraction (a literal, a decimal cast, an exact division), or whose column type comes from `--schema`, is rewritten with `TRUNC(x)` or `ROUND(x, 0)` (`ROUND(toDecimal128(x, 10), 0)` for ClickHouse, which reports an error for a value outside that type); any other is copied, except to MySQL and MariaDB | `ROUND(x)` or `TRUNC(x)` / `FLOOR(x)` before the cast |
| `a & b`, `a \| b`, `a ^ b`, `~a`, `a << n` with a negative number, to or from MySQL and MariaDB | Every result is an unsigned 64-bit number there: `7 ^ -1` is `18446744073709551608`, and `-8` elsewhere. The bits are the same. A right shift of a negative number and a shift by a negative count differ too | `CAST(a ^ b AS SIGNED)` on MySQL and MariaDB |
| `GROUP_CONCAT` result length | MySQL cuts the result at `group_concat_max_len` bytes (1024 by default) and MariaDB at 1 MB, with a warning; SQLite, PostgreSQL `STRING_AGG` and Oracle `LISTAGG` do not cut it (SQL Server and Oracle raise an error past 8000 / 4000 bytes for non-`MAX` types) | `SET SESSION group_concat_max_len = ...` before the query on MySQL and MariaDB |
| Division by zero `1 / 0`, `1 DIV 0` | NULL: MySQL, MariaDB, SQLite. Error: PostgreSQL, SQL Server, Oracle. `inf`: ClickHouse | `1 / NULLIF(d, 0)` gives NULL everywhere |
| `LEFT JOIN` and `NOT IN` with NULL to and from ClickHouse | ClickHouse fills the columns of a row without a match with `0` or `''`, unless `join_use_nulls = 1` is set, and `NOT IN` ignores a NULL from a column or a subquery (a `NULL` written in the list is translated) | Set `join_use_nulls = 1`; add `IS NOT NULL` to the subquery of a `NOT IN` |
| `'a' \|\| NULL` (written as `CONCAT` for MySQL and MariaDB, as `+` for SQL Server) | NULL on every engine except Oracle, which returns `'a'` | `COALESCE(a, '') \|\| COALESCE(b, '')`; when every operand is NULL this is `''` elsewhere and NULL on Oracle, which stores `''` as NULL (see the next row) |
| Empty string `''` | Oracle stores and compares `''` as NULL: `'' IS NULL` is true and `'' = ''` is not true. Every other engine keeps `''` | Do not use `''` as a value distinct from NULL when Oracle is a target |
| `'a' = 'A'` | Equal: MySQL, MariaDB, SQL Server (case-insensitive default collations). Different: PostgreSQL, Oracle, SQLite, ClickHouse | `LOWER(a) = LOWER(b)` for a case-insensitive match (ASCII letters only on SQLite without ICU) |
| `'ABC' LIKE 'a%'` | Match: MySQL, MariaDB, SQL Server, SQLite. No match: PostgreSQL, Oracle, ClickHouse | `LOWER(a) LIKE LOWER(b)`, or `ILIKE`, which `transpile` rewrites to that form for targets without it. For non-ASCII text this holds only where the target folds case beyond ASCII: SQLite's built-in `LOWER` and `LIKE` fold only ASCII letters (`LOWER('É')` stays `'É'`) unless it is built with ICU, and the other engines fold by their collation or locale |
| `'abc' = 0` | True: MySQL, MariaDB (the string converts to `0`). False: SQLite. Error: PostgreSQL, SQL Server, Oracle, ClickHouse | Compare a string with a string (`code = '0'`) and a number with a number |
| `LOCATE('a', 'Ada')`, `INSTR('Ada', 'a')` | 1: MySQL, MariaDB, SQL Server `CHARINDEX`. 3: PostgreSQL, Oracle, SQLite, ClickHouse | `LOCATE('a', LOWER(s))` with a lower-case search text gives 1 on every engine |

The case-sensitivity rows depend on the collation of the database or column;
the results above are the engines' defaults.

#### DDL options

`CREATE TABLE`, `CREATE INDEX`, `ALTER TABLE` and `DROP` options are copied only to a
target engine that accepts them with the same meaning. Any other option fails
at its position with an error that names it. An option the table does not list
fails for every checked target. Each row was run on the engine versions in
[Target versions](#target-versions).

| Options | Kept for |
|---------|----------|
| `ENGINE=`, `CHARSET=`, `COLLATE=`, `AUTO_INCREMENT=`, `COMMENT=`, `ROW_FORMAT=`, `KEY_BLOCK_SIZE=`, `STATS_*`, index and `ALTER` `ALGORITHM=` / `LOCK=`, index `USING BTREE` | MySQL, MariaDB (MySQL: not `ENGINE=Aria`, `ROW_FORMAT=PAGE`, `ALGORITHM=NOCOPY` or `uca1400` / `nopad` collations; MariaDB: not `ENGINE=ARCHIVE` / `BLACKHOLE`) |
| `COMPRESSION=`, `ENCRYPTION=` | MySQL (MariaDB writes `PAGE_COMPRESSED`, `ENCRYPTED`) |
| `PAGE_COMPRESSED`, `PAGE_COMPRESSION_LEVEL`, `PAGE_CHECKSUM`, `TRANSACTIONAL`, `ENCRYPTED`, `ENCRYPTION_KEY_ID`, `WITH SYSTEM VERSIONING` | MariaDB |
| `PCTFREE`, `PCTUSED`, `INITRANS`, `STORAGE (...)`, `LOGGING`, `NOLOGGING`, `PARALLEL`, `COMPRESS ...`, `CACHE`, index `ONLINE`, `REVERSE`, `LOCAL`, `GLOBAL` | Oracle |
| `WITH (fillfactor = ...)` and other storage parameters, `USING heap`, `WITHOUT OIDS`, `ON COMMIT DROP`, `INHERITS`, `PARTITION OF`, `UNLOGGED`, `NULLS [NOT] DISTINCT`, `CREATE INDEX CONCURRENTLY`, index `USING gin` | PostgreSQL (index `WITH (fillfactor = n)` also SQL Server) |
| `WITH (DATA_COMPRESSION = ...)` and other `WITH` options, `ON [filegroup]`, `TEXTIMAGE_ON`, `FILESTREAM_ON` | SQL Server (index `WITH (FILLFACTOR = n)` also PostgreSQL) |
| `INCLUDE (...)` | PostgreSQL, SQL Server |
| `ON COMMIT DELETE ROWS`, `ON COMMIT PRESERVE ROWS` | PostgreSQL, Oracle |
| `STRICT`, `WITHOUT ROWID` | SQLite |
| `TABLESPACE` | none: names belong to one server, and MariaDB ignores the clause |
| `PARTITION BY` | MySQL, MariaDB; between them and Oracle for `HASH (col) PARTITIONS n` and `RANGE (col)` with integer `VALUES LESS THAN` bounds, when `col` is one integer column of the statement that every `PRIMARY KEY` and `UNIQUE` key includes |
| `CREATE TEMPORARY TABLE` (also `TEMP`, `LOCAL TEMPORARY`, PostgreSQL `GLOBAL TEMPORARY`) | PostgreSQL, SQLite, MySQL, MariaDB, ClickHouse, written `TEMPORARY` where the spelling differs; not Oracle or SQL Server (`#t`) |
| `CREATE GLOBAL TEMPORARY TABLE` (permanent definition) | Oracle |
| `PRIVATE TEMPORARY`, `TRANSIENT`, `VOLATILE` tables | none |
| `DROP TEMPORARY TABLE` | MySQL, MariaDB, ClickHouse |
| `DROP INDEX CONCURRENTLY` | PostgreSQL |

An invisible index is translated: MySQL and Oracle `INVISIBLE` is MariaDB
`IGNORED`, and MariaDB `NOT IGNORED` is `VISIBLE`.

#### Target versions

The checks assume these engine versions: Oracle 19c, MySQL 8.4 LTS,
MariaDB 11, PostgreSQL 17, SQL Server 2019 or later, SQLite 3 and current
ClickHouse. A construct that only a newer release accepts stays an error, for
example `GROUP BY ALL` and `QUALIFY` for Oracle (both need 23ai). Snowflake,
BigQuery, Redshift and the generic dialect have no engine to check against, so
their output is not checked.

---

### `gosqlx stats` - Object Pool Counters

Print the object pool counters of the current process: gets (pool
retrievals), puts (pool returns) and active (currently borrowed) for the
`tokenizer`, `parser` and `ast` pools. A fresh `gosqlx stats` process has done
no parsing, so its counters start at zero.

#### Syntax

```bash
gosqlx stats [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--json` | bool | false | Output as JSON |

#### Examples

```bash
gosqlx stats
# POOL                       GETS       PUTS     ACTIVE
# ----                       ----       ----     ------
# ast                           0          0          0
# parser                        0          0          0
# tokenizer                     0          0          0

gosqlx stats --json
```

---

### `gosqlx watch` - Re-run on File Changes

Watch `.sql` files, directories (recursively) or glob patterns. Every watched
file is processed once at start-up, then again whenever it is written or
created, until you press Ctrl+C.

- `validate` mode (default) parses each file and prints a timestamped `Valid`,
  `Invalid` or error line per file.
- `format` mode rewrites each file in place through the same checked path as
  `gosqlx format -i`, printing `Formatted` or `No changes needed`.

Both modes take the dialect from `validate.dialect` and the format style from
`format.*` in the [configuration file](#configuration-file-locations).
`--dialect` overrides the dialect.

#### Syntax

```bash
gosqlx watch [file|dir...] [flags]
```

#### Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--mode` | string | validate | `validate` or `format`; any other value is an error |
| `--dialect` | string | `validate.dialect`, else none | SQL dialect used to parse (and format) files |
| `--params` | bool | false | Read [application parameters](#application-parameters) (`?`, `:name`, `%s`, `%(name)s`) in every dialect |
| `--jinja` | bool | false | Read [Jinja and dbt templates](#jinja-and-dbt-templates) and keep every construct as written |
| `--debounce` | int | 300 | Delay in milliseconds before a change event is handled |
| `--clear` | bool | false | Clear the screen when a change is handled |
| `--watch-verbose` | bool | false | List the watched files and print watcher errors |

#### Examples

```bash
# Watch the .sql files in the current directory
gosqlx watch *.sql

# Re-format SQL Server files in place as they change
gosqlx watch --mode format --dialect sqlserver queries/

# Watch a schema file and a directory, with a longer debounce
gosqlx watch --debounce 500 schema.sql migrations/
```

---

### `gosqlx config` - Configuration Management

Manage GoSQLX configuration files for persistent settings.

#### Syntax

```bash
gosqlx config [command] [flags]
```

#### Subcommands

| Command | Description |
|---------|-------------|
| `init` | Create a default configuration file |
| `validate` | Validate configuration file |
| `show` | Show current configuration |

#### Configuration File Locations

Configuration files are searched in this order (highest priority first):

1. **Current directory**: `.gosqlx.yml`
2. **Home directory**: `~/.gosqlx.yml`
3. **System-wide**: `/etc/gosqlx.yml`

CLI flags always override configuration file settings.

#### Examples

```bash
# Create .gosqlx.yml in current directory
gosqlx config init

# Create in specific location
gosqlx config init --path ~/.gosqlx.yml

# Replace an existing file
gosqlx config init --force

# Validate configuration file
gosqlx config validate

# Validate specific file
gosqlx config validate --file /path/to/config.yml

# Show current configuration (YAML)
gosqlx config show

# Show as JSON
gosqlx config show --format json
```

#### Configuration Schema

```yaml
# Format settings - controls SQL formatting behavior
format:
  indent: 2                    # Indentation size (0-8 spaces)
  uppercase_keywords: true     # Convert keywords to uppercase
  max_line_length: 0           # Break longer lines (0-500, 0 = no limit)
  compact: false               # Minimal whitespace format

# Validation settings - controls SQL validation behavior
validate:
  dialect: postgresql          # SQL dialect (generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse, duckdb)
  strict_mode: false           # Fail validate when a statement is not fully checked
  recursive: false             # Recursively process directories
  pattern: "*.sql"             # File pattern for recursive processing
  security:
    max_file_size: 10485760    # Bytes per SQL file (default and maximum: 10 MiB)

# Output settings - controls result display
output:
  format: auto                 # Output format (json, yaml, table, tree, auto)
  verbose: false               # Enable verbose output

# Analyze settings - controls analysis features
analyze:
  security: true               # Enable security analysis
  performance: true            # Enable performance analysis
  complexity: true             # Enable complexity analysis
  all: false                   # Enable all analysis features
```

See [Configuration](CONFIGURATION.md) for complete configuration guide.

---

### `gosqlx completion` - Shell Autocompletion

Generate autocompletion script for your shell.

#### Syntax

```bash
gosqlx completion [shell] [flags]
```

#### Supported Shells

- bash
- zsh
- fish
- powershell

#### Examples

```bash
# Bash
gosqlx completion bash > /etc/bash_completion.d/gosqlx

# Zsh
gosqlx completion zsh > "${fpath[1]}/_gosqlx"

# Fish
gosqlx completion fish > ~/.config/fish/completions/gosqlx.fish

# PowerShell
gosqlx completion powershell > gosqlx.ps1
```

---

## Global Flags

Available for all commands:

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-v, --verbose` | bool | false | Enable verbose output |
| `-o, --output FILE` | string | stdout | Output to file instead of stdout |
| `-f, --format FORMAT` | string | auto | Output format (auto, json, yaml, table, tree) |
| `-h, --help` | bool | false | Help for any command |
| `--version` | bool | false | Show version information |

`-o` also works for `parse` and `transpile`.
`-f`/`-o` map onto `validate`'s `--output-format`/`--output-file`, and commands
that cannot honour them reject them instead of ignoring them.

---

## Application Parameters

SQL in application code holds parameters that a driver fills in later. No
database accepts all of the notations, so by default each dialect reads only its
own (`?` in MySQL and SQLite, `:name` in Oracle, `$1` everywhere).

`--params` makes `validate`, `format`, `lint`, `parse`, `analyze` and `watch` read
the common notations in every dialect, next to the dialect's own:

| Notation | Used by |
|----------|---------|
| `?`, `?1` | JDBC, ODBC, `database/sql` with MySQL and SQLite, `mysql2` |
| `:name`, `:1` | SQLAlchemy, JPA, Rails, PDO, Dapper with Oracle |
| `%s` (also `%b`, `%t`) | psycopg, MySQLdb, PyMySQL |
| `%(name)s` | psycopg, MySQLdb, PyMySQL |

```bash
gosqlx format --params --dialect postgresql query.sql
gosqlx lint --params "SELECT id FROM users WHERE id = %(id)s"
```

Set `validate.params: true` in `.gosqlx.yml` to make it the default.

- Formatting keeps every parameter as written.
- A character that already has a meaning where it stands keeps it: `a % b`,
  `data ? 'key'`, `a[1:n]` and `x::int` read as before.
- A parameter can stand for a list (`IN %s`, `IN :ids`), for all rows
  (`VALUES %s`), for an interval (`INTERVAL %s`) and for the string of a typed
  literal (`DATE %s`).
- `%%` is the modulo operator, as the drivers that use `%s` require it.
- A parameter stands for a value. One in the place of a table or column name
  (`FROM %s`) is still a syntax error.
- `transpile` has no `--params`: it reads only the parameters of the source
  dialect.

In Go, use `gosqlx.WithParameters()` with `ParseTree` and `LintWithOptions`, and
`FormatOptions.Parameters` with `Format` and `FormatWithDialect`.

## Jinja and dbt Templates

`--jinja` makes `validate`, `format`, `lint` and `watch` read SQL files that hold
Jinja, such as dbt models. Every `{{ }}`, `{% %}` and `{# #}` is written back as it
was.

```bash
gosqlx format --jinja --dialect snowflake -i models/orders.sql
gosqlx lint --jinja --dialect bigquery -r models/
```

Set `validate.jinja: true` in `.gosqlx.yml` to make it the default. It works
together with `--params`.

GoSQLX does not run the template. It reads the SQL around the constructs and takes
each `{{ }}` for what fits its place: a name or value, a whole query, or nothing.

- Formatting changes only the case and the spacing of the SQL. It adds no `AS` or
  `INNER` next to a construct, because what the construct stands for is unknown.
- Some parts are kept as written and are neither formatted nor linted: macros,
  `{% set x %}…{% endset %}`, `{% raw %}`, every `{% elif %}` and `{% else %}`
  branch, and an `{% if loop.… %}`. A file that holds only macros stays unchanged.
- A construct inside an SQL comment is part of the comment.
- `lint --auto-fix` leaves out a correction that would move SQL across a construct,
  such as that of a leading comma after `{% for … %}`. It makes the others.
- An [ignore comment](LINTING_RULES.md#ignore-comments) has to be an SQL comment
  (`-- gosqlx:ignore L016`), not a `{# #}`.
- When GoSQLX cannot put every construct back in its place, it reports an error and
  writes nothing.
- A block tag without its partner, such as an `{% if %}` with no `{% endif %}`, is a
  syntax error.
- A `{{ }}` in the place of an operator (`WHERE a {{ op }} 1`) or of a whole assignment
  (`SET {{ assignments }}`) is a syntax error.

In Go, use `gosqlx.WithJinja()` with `ParseTree` and `LintWithOptions`, and
`FormatOptions.Jinja` with `Format` and `FormatWithDialect`.

## Dialect Names and Aliases

Every `--dialect` flag takes a canonical dialect name in any casing (`gosqlx validate
--list-dialects` prints them). These aliases are accepted too:

| Alias | Dialect |
|-------|---------|
| `postgres`, `pg` | `postgresql` |
| `mssql`, `tsql`, `sql-server`, `sql_server` | `sqlserver` |
| `sqlite3` | `sqlite` |
| `plsql`, `pl/sql` | `oracle` |
| `ch` | `clickhouse` |
| `bq` | `bigquery` |
| `ansi`, `standard` | `generic` |

```bash
gosqlx validate --dialect pg "SELECT 1"
gosqlx format --dialect tsql script.sql
```

Unknown names are rejected with an error that lists the valid names.

---

## Configuration

### Configuration File Locations

GoSQLX reads one configuration file, the first one it finds:

1. The file the `GOSQLX_CONFIG` environment variable names. It is an error if that file is missing or invalid
2. Current directory: `.gosqlx.yml`
3. Home directory: `~/.gosqlx.yml`
4. System-wide: `/etc/gosqlx.yml`

### Configuration Precedence

Files are not merged. For each setting, the first of these that sets it applies:
1. CLI flags
2. The configuration file that was found
3. Built-in defaults

### Example Configuration

**Team configuration** (`.gosqlx.yml`):

```yaml
format:
  indent: 2
  uppercase_keywords: true
  max_line_length: 100

validate:
  dialect: postgresql
  strict_mode: true

analyze:
  security: true
  performance: true
```

---

## Input Methods

GoSQLX supports multiple input methods for all commands.

### File Input

```bash
# Single file
gosqlx validate query.sql

# Multiple files
gosqlx validate query1.sql query2.sql query3.sql

# Glob patterns (must quote; "*" does not cross directories, use -r for those)
gosqlx validate "*.sql"
gosqlx validate "queries/*.sql"

# Directory (with -r flag)
gosqlx validate -r ./queries/
```

### Direct SQL String

```bash
# Auto-detected as SQL string (not file path)
gosqlx validate "SELECT * FROM users"
gosqlx format "SELECT * FROM users WHERE id = 1"
gosqlx analyze "SELECT COUNT(*) FROM orders"
gosqlx validate --dialect postgresql "CALL p(1, 'x')"   # any statement: COMMIT, GRANT, SET, COPY, VALUES, ...
```

An argument is a file when it exists. An argument with no whitespace that contains a path separator or glob character, or ends in `.sql` or `.txt`, is taken for a path, and if it does not exist the command fails with `file not found`. Every other argument is parsed as SQL, so the parser reports misspelled keywords (`SELEC * FROM t`) with a position. Stdin is always SQL.

### Stdin/Pipeline

```bash
# Pipe from echo
echo "SELECT * FROM users" | gosqlx validate

# Pipe from cat
cat query.sql | gosqlx format

# Explicit stdin marker
gosqlx validate -

# Input redirection
gosqlx validate < query.sql

# Output redirection
cat query.sql | gosqlx format > formatted.sql

# Chained commands
cat query.sql | gosqlx format | gosqlx validate
```

### Supported File Extensions

- `.sql` - SQL files (primary)
- `.txt` - Text files containing SQL
- Files without extension (also supported)

---

## Output Formats

### Text (Default)

Human-readable output with colors and formatting.

```bash
gosqlx validate query.sql
# ✓ query.sql is valid
```

### JSON

Structured JSON for programmatic consumption.

```bash
gosqlx validate -f json query.sql
# {"command": "validate", "input": {"type": "file", "files": ["query.sql"], "count": 1},
#  "status": "success", "results": {"valid": true, "total_files": 1, "valid_files": 1, "invalid_files": 0}}

gosqlx analyze -f json query.sql > analysis.json
```

### YAML

Human-readable structured output.

```bash
gosqlx parse -f yaml query.sql
# type: AST
# statements:
#     - type: SelectStatement
#       details:
#         columns: 1
# token_count: 4
```

### Table and Tree

`parse -f table` and `parse -f tree` print the same plain-text AST summary
(the statement kinds with per-statement details). They do not draw a tree; use
the `--tree` flag for the tree drawing.

```bash
gosqlx parse -f table "SELECT id FROM users"
# AST Structure:
#   Type: AST
#   Statements: 1
#   Token Count: 5
#   SQL Compliance: ~80-85% SQL-99
#
# Statements:
#   [1] SelectStatement
#       columns: 1
#       has_from: true

gosqlx parse --tree "SELECT id, name FROM users WHERE id = 1"
# AST Tree Structure:
# ├── AST Root
# └── SelectStatement
#     ├── Columns (2 items)
#     ├── From (1 tables)
#     ├── Where
```

### SARIF

SARIF 2.1.0 format for GitHub Code Scanning integration.

```bash
gosqlx validate --output-format sarif --output-file results.sarif queries/
```

---

## Security & Validation

GoSQLX CLI implements comprehensive security validation to protect against malicious input.

### File Size Limits

The CLI allows up to 10 MiB (10,485,760 bytes) per SQL file. Set `validate.security.max_file_size` in [the CLI configuration](CONFIGURATION.md) to enforce a lower limit in bytes. A file exactly at the limit passes the size check.

An omitted, blank or zero value uses the default. Values above `10485760` are capped at 10 MiB. Negative or nonnumeric values cause a configuration error. Inline SQL and stdin keep their fixed 10 MiB limit.

The same file limit applies to `validate`, `format`, `parse`, `analyze`, `lint`, `highlight`, `transpile`, `optimize`, `watch` and `action`. For `gosqlx action`, `--config` selects the file that supplies this limit.

```bash
# Rejected - file too large
$ gosqlx validate huge.sql
Error: file too large: 11534336 bytes (max 10485760 bytes)
```

### Path Traversal Protection

Blocks attempts to access files outside intended directories.

```bash
# Rejected - path traversal detected
$ gosqlx validate "../../etc/passwd"
Error: security validation failed: path traversal detected
```

### Symlink Protection

Symlinks are blocked by default for security.

```bash
# Rejected - symlink detected
$ gosqlx validate symlink.sql
Error: symlink detected (symlinks are blocked for security)
```

### File Type Restrictions

**Allowed**: `.sql`, `.txt`, files without extension
**Blocked**: `.exe`, `.bat`, `.sh`, `.py`, `.js`, `.dll`, `.so`, `.jar`, and all other executable/binary formats

```bash
# Rejected - executable file
$ gosqlx validate malware.exe
Error: unsupported file extension: .exe (allowed: [.sql .txt ])
```

### Special File Protection

- Blocks device files (`/dev/null`, `/dev/random`, etc.)
- Rejects directories, pipes, and sockets
- Only regular files are accepted

```bash
# Rejected - device file
$ gosqlx validate /dev/null
Error: not a regular file: /dev/null
```

For more details, see the [Security Validation Package](https://github.com/ajitpratap0/GoSQLX/tree/main/cmd/gosqlx/internal/validate).

---

## CI/CD Integration

GoSQLX is designed for seamless CI/CD integration with proper exit codes and output formats.

### GitHub Actions

```yaml
name: SQL Validation
on: [push, pull_request]

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.27'
      - name: Install GoSQLX
        run: go install github.com/ajitpratap0/GoSQLX/cmd/gosqlx@latest
      - name: Validate SQL
        run: gosqlx validate -r --strict queries/
      - name: Lint SQL
        run: gosqlx lint --fail-on-warn -r queries/
      - name: Format check
        run: gosqlx format --check queries/
```

### GitHub Code Scanning

```yaml
- name: SQL Security Scan
  run: gosqlx validate --output-format sarif --output-file results.sarif queries/
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results.sarif
```

### GitLab CI

```yaml
sql-validation:
  stage: test
  script:
    - go install github.com/ajitpratap0/GoSQLX/cmd/gosqlx@latest
    - gosqlx validate -r --strict queries/
    - gosqlx lint --fail-on-warn -r queries/
    - gosqlx format --check queries/
```

### Pre-commit Hook

```bash
#!/usr/bin/env bash
# .git/hooks/pre-commit

# Format check
gosqlx format --check *.sql
if [ $? -ne 0 ]; then
    echo "SQL files need formatting. Run: gosqlx format -i *.sql"
    exit 1
fi

# Lint check
gosqlx lint --fail-on-warn *.sql
if [ $? -ne 0 ]; then
    echo "SQL linting failed. Fix violations and try again."
    exit 1
fi

# Validation
gosqlx validate *.sql
if [ $? -ne 0 ]; then
    echo "SQL validation failed."
    exit 1
fi
```

### Task/Makefile Integration

**Taskfile.yml** (using [go-task](https://taskfile.dev)):

```yaml
version: '3'

tasks:
  sql:validate:
    desc: Validate SQL files
    cmds:
      - gosqlx validate -r queries/

  sql:format:
    desc: Format SQL files in place
    cmds:
      - gosqlx format -i queries/

  sql:format:check:
    desc: Check SQL formatting
    cmds:
      - gosqlx format --check queries/

  sql:lint:
    desc: Lint SQL files
    cmds:
      - gosqlx lint -r queries/

  sql:analyze:
    desc: Analyze SQL security
    cmds:
      - for f in queries/*.sql; do gosqlx analyze --all "$f"; done

  sql:check:
    desc: Full SQL check suite
    cmds:
      - task: sql:format:check
      - task: sql:lint
      - task: sql:validate
```

Run with: `task sql:validate`, `task sql:format`, or `task sql:check`

---

## Performance

Measured numbers for parsing, formatting and validation, with the hardware and
method behind them, are published on the [benchmarks page](https://gosqlx.dev/benchmarks/). For
faster runs:

1. **Use batch processing** for multiple files with glob patterns
2. **Enable verbose output only when needed** (`-v` adds overhead)
3. **Use JSON format for scripts** (faster than table/tree formats)
4. **Leverage SARIF format** for GitHub Code Scanning integration
5. **Use --quiet mode** for scripts (minimal output overhead)

---

## Examples & Use Cases

### Validate and Format Workflow

```bash
# Validate all SQL files
gosqlx validate -r queries/

# Format with consistent style
gosqlx format -i --indent 2 --uppercase queries/

# CI format check (a directory expands to its *.sql files; format has no -r flag)
gosqlx format --check queries/ || exit 1
```

### Security Analysis

```bash
# Scan for SQL injection vulnerabilities
gosqlx analyze --security query.sql

# Comprehensive analysis
gosqlx analyze --all query.sql

# Batch security scan with JSON output
for f in queries/*.sql; do gosqlx analyze --security -f json "$f"; done > security-report.json
```

### Linting for Code Quality

```bash
# Lint with strict rules
gosqlx lint --fail-on-warn -r queries/

# Auto-fix where possible
gosqlx lint --auto-fix -r queries/

# Custom line length
gosqlx lint --max-length 120 -r queries/
```

### AST Inspection

```bash
# Parse to JSON for analysis
gosqlx parse -f json complex_query.sql > ast.json

# Visualize tree structure
gosqlx parse -f tree complex_query.sql

# Extract tokens
gosqlx parse --tokens query.sql
```

### Multi-Dialect Support

```bash
# PostgreSQL validation
gosqlx validate --dialect postgresql pg_query.sql

# MySQL validation
gosqlx validate --dialect mysql mysql_query.sql

# SQL Server validation
gosqlx validate --dialect sqlserver tsql_query.sql

# parse, format, analyze and lint take the same flag
gosqlx format --dialect mysql "SELECT * FROM t LIMIT 5, 10"
gosqlx parse --dialect clickhouse query.sql
gosqlx analyze --dialect sqlserver tsql_query.sql
gosqlx lint --dialect oracle oracle_query.sql
```

### Pipeline Processing

```bash
# Format then validate
cat query.sql | gosqlx format | gosqlx validate

# Validate multiple files via pipeline
find queries/ -name "*.sql" | xargs gosqlx validate

# Format and save
for file in queries/*.sql; do
  gosqlx format "$file" > "formatted/$file"
done
```

---

## Troubleshooting

### Common Issues

#### File not found

```bash
$ gosqlx validate missing.sql
Error: cannot access file missing.sql: no such file or directory
```

**Solution**: Verify file path is correct and file exists.

#### Invalid SQL

```bash
$ gosqlx validate "SELECT * WHERE"
Error at line 1, column 11: expected FROM clause
  SELECT * WHERE
           ^^^^^
```

**Solution**: Fix SQL syntax based on error message.

#### Large file rejected

```bash
$ gosqlx validate huge.sql
Error: file too large: 15728640 bytes (max 10485760 bytes)
```

**Solution**: Split the script at statement boundaries so each file fits the [file size limit](#file-size-limits). The 15 MiB file in this example exceeds the 10 MiB ceiling.

#### Format check failed in CI

```bash
$ gosqlx format --check query.sql
File needs formatting: query.sql
```

**Solution**: Run `gosqlx format -i query.sql` to fix formatting.

#### Glob pattern not working

```bash
$ gosqlx validate *.sql
Error: no such file or directory: *.sql
```

**Solution**: Quote glob patterns: `gosqlx validate "*.sql"`

#### Configuration not loading

```bash
# Show which config is being used
gosqlx config show

# Validate config file
gosqlx config validate --file .gosqlx.yml
```

**Solution**: Ensure `.gosqlx.yml` is in current directory, home directory, or `/etc/`.

### Error Handling

GoSQLX provides detailed error messages with context:

```bash
$ gosqlx validate "SELECT * FORM users"
Error at line 1, column 10: expected FROM, got IDENT 'FORM'
  SELECT * FORM users
           ^^^^
Hint: Did you mean 'FROM'?
```

### Debug Mode

Enable verbose output for detailed information:

```bash
gosqlx -v validate query.sql
gosqlx --verbose format query.sql
gosqlx lsp --log /tmp/lsp.log  # LSP debug logging
```

### Getting Help

```bash
# General help
gosqlx --help

# Command-specific help
gosqlx validate --help
gosqlx format --help
gosqlx lint --help

# Show version
gosqlx --version
```

---

## SQL Dialect Support

GoSQLX supports multiple SQL dialects with dialect-specific features:

### Supported Dialects

| Dialect | Identifier | Special Features |
|---------|-----------|------------------|
| PostgreSQL | `postgresql` | JSONB, arrays, LATERAL JOIN, DISTINCT ON, FILTER clause |
| MySQL | `mysql` | Backtick identifiers, `LIMIT offset, count`, `\|\|` as logical OR |
| MariaDB | `mariadb` | MySQL syntax plus SEQUENCE DDL, temporal tables, CONNECT BY |
| SQL Server | `sqlserver` | Bracket identifiers, T-SQL syntax, TOP, PIVOT/UNPIVOT |
| Oracle | `oracle` | `:1`/`:name` bind variables, CONNECT BY, PRIOR |
| SQLite | `sqlite` | SQLite-specific features, `?` placeholders |
| Snowflake | `snowflake` | VARIANT paths, `@stage`, QUALIFY, MATCH_RECOGNIZE |
| BigQuery | `bigquery` | Keyword set and composite field access |
| Redshift | `redshift` | Keyword set |
| ClickHouse | `clickhouse` | PREWHERE, FINAL, SETTINGS, table functions, parametric aggregates |
| DuckDB | `duckdb` | FROM-first queries, `EXCLUDE`/`REPLACE`/`RENAME`, `COLUMNS()`, lists, structs and lambdas, `PIVOT`/`UNPIVOT`, `ASOF`/`SEMI`/`ANTI`/`POSITIONAL` joins, `USING SAMPLE`, macros. Parsed, formatted and linted; not translated yet |
| Generic | `generic` | Standard SQL only |

Dialect names are case-insensitive; an unknown name is an error that lists the valid names. The aliases `mssql`, `sql-server`, `sql_server` and `tsql` (SQL Server), `pg` and `postgres` (PostgreSQL), `sqlite3` (SQLite), `plsql` and `pl/sql` (Oracle), `ch` (ClickHouse), `bq` (BigQuery) and `ansi` and `standard` (generic) are accepted everywhere the canonical names are (CLI, WASM, C/Python bindings, MCP, LSP). The same 12 names are accepted by every command's `--dialect` flag, the config file, the LSP server and the MCP `validate_sql` tool (see `keywords.DialectNames()`).

### Advanced SQL Features Supported

- **Window Functions**: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, FIRST_VALUE, LAST_VALUE, NTILE
- **CTEs**: WITH clause, recursive CTEs
- **Set Operations**: UNION, UNION ALL, EXCEPT, INTERSECT
- **JOINs**: LEFT, RIGHT, INNER, FULL OUTER, CROSS, NATURAL, LATERAL
- **Advanced Expressions**: BETWEEN, IN, LIKE, IS NULL, CASE WHEN
- **Modern SQL**: Materialized views, MERGE statements, GROUPING SETS, ROLLUP, CUBE
- **PostgreSQL Extensions**: JSON/JSONB operators, DISTINCT ON, FILTER clause, RETURNING clause

---

## Contributing

To contribute to the GoSQLX CLI:

1. Fork the repository
2. Create a feature branch
3. Add tests for new CLI features
4. Submit a pull request

See [CONTRIBUTING.md](https://github.com/ajitpratap0/GoSQLX/blob/main/CONTRIBUTING.md) for detailed guidelines.

---

## Related Documentation

- [LSP Guide](LSP_GUIDE.md) - Complete LSP server documentation and IDE integration
- [Linting Rules](LINTING_RULES.md) - All 30 linting rules (L001-L030) reference
- [Configuration Guide](CONFIGURATION.md) - Configuration file (.gosqlx.yml) guide
- [Getting Started](GETTING_STARTED.md) - Quick start guide for new users
- [Usage Guide](USAGE_GUIDE.md) - Comprehensive usage guide
- [SQL Compatibility](SQL_COMPATIBILITY.md) - SQL dialect compatibility matrix

---

## License

GoSQLX CLI is licensed under the Apache License 2.0. See [LICENSE](../LICENSE) for details.
