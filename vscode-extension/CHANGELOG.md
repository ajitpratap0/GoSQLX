# Change Log

All notable changes to the "GoSQLX" extension will be documented in this file.

## [1.21.0] - 2027-01-01

Bundles the GoSQLX v1.21.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Added
- **Lint diagnostics**: set `gosqlx.lintProfile` to `core` (ten style rules) or
  `full` (all 30 rules). The default, `off`, checks syntax only. The `rules`,
  `ignore` and `default_severity` settings of `.gosqlx.yml` apply, and
  `-- gosqlx:ignore L016` silences one finding.
- **Navigation and rename**: go to definition, find references and rename for
  tables, views, table aliases and common table expressions in the open file.
- **DuckDB**: set `gosqlx.dialect` to `duckdb`.

### Fixed
- **Settings that had no effect**: `gosqlx.validation.enable`,
  `gosqlx.format.indentSize`, `gosqlx.format.uppercaseKeywords` and
  `gosqlx.performance.collectMetrics` now work, without a restart. The first
  three are window settings. If you had turned validation off, diagnostics now
  disappear.
- **Analyze SQL** uses `gosqlx.dialect`, so it no longer rejects SQL such as
  SQL Server's `SELECT TOP 5`.
- **Completion and hover at the end of a line** use the word being typed.

### Security
- The bundled language server no longer writes SQL text to its log file or shows
  passwords in error messages.
- Update `minimatch` to 11.0.31 (GHSA-p9q2-3w37-w9wr).

## [1.20.1] - 2027-01-01

### Security
- The bundled language server no longer writes SQL text to its log file or shows
  passwords in error messages.

## [1.20.0] - 2026-12-25

Bundles the GoSQLX v1.20.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Changed
- **Formatting SQL Server statements**: Format Document prints `IF`, `WHILE`,
  `DECLARE`, `SET @v`, `PRINT`, `RETURN`, `THROW`, `RAISERROR`, `WAITFOR` and
  `EXEC` from the parsed statement. For example, `set @Count+=1` becomes
  `SET @Count += 1`, and each `IF` or `WHILE` body goes on its own indented
  line.
- **Diagnostics inside SQL Server statements**: lint rules now check the
  conditions, bodies and queries of these statements.
- **Faster completion and diagnostics**: completion lists take about half the
  time and a third of the memory to build.

### Fixed
- **Quoted names that contain a dot**: Format Document keeps the quotes of a
  name such as `s."a.b"` in every statement that supports it, instead of
  writing a different name or refusing to format.
- **SQLite `UPDATE` and `DELETE`**: a target alias keeps its `AS`, which SQLite
  requires.

## [1.19.0] - 2026-12-17

Bundles the GoSQLX v1.19.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Changed
- **Formatting SQL Server blocks**: Format Document prints SQL Server
  `BEGIN ... END` and `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` blocks
  from the parsed statements, and each statement inside a block now ends with
  `;`. For example, `BEGIN TRY UPDATE a SET x = 1 UPDATE b SET y = 2 END TRY
  ...` becomes `BEGIN TRY UPDATE a SET x = 1; UPDATE b SET y = 2; END TRY ...`.
  The output is valid T-SQL with the same meaning.
- **Invalid UTF-8 in server messages**: where a string in a language server
  response held invalid UTF-8, the server now writes the replacement character
  as the raw character U+FFFD instead of the escape `\ufffd`. The decoded
  strings are identical. The server still accepts messages with invalid UTF-8
  (replaced with U+FFFD) or duplicate keys (the last one wins), as before.
- **Outline detail for SQL Server blocks**: the document outline shows the
  statement kind in a symbol's detail instead of a Go type name, for example
  `BEGIN TRY` (was `*ast.TryCatchStatement`), `BEGIN` and `IF`.
- **UTF-16 columns**: diagnostic, symbol and code-action ranges count UTF-16
  code units, as the protocol requires, so ranges on lines with non-ASCII text
  move to where the editor expects them.
- **Bundled server built with Go 1.27**: the bundled `gosqlx` binaries are
  built with Go 1.27. On macOS they need macOS 13 (Ventura) or later.

### Fixed
- **Language server protocol**: the server negotiates `positionEncoding`
  (LSP 3.17), matches the `Content-Length` header case-insensitively, answers a
  request over the rate limit with `RequestCancelled`, and returns an empty
  result instead of an internal error for a negative hover, completion or
  signature-help position.
- **Unknown dialect setting**: an unknown `gosqlx.dialect` value shows a
  warning that lists the valid dialects, and the server falls back to
  `generic`, instead of the value being ignored without notice.

## [1.18.2] - 2026-12-09

Bundles the GoSQLX v1.18.2 language server, which parses SQL Server cursor
statements, BREAK, CONTINUE, GOTO and labels. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

## [1.18.1] - 2026-12-09

Bundles the GoSQLX v1.18.1 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Changed
- **New icon**: the extension uses the project's new mark, a green monogram on
  a dark rounded tile, in place of the mascot.

### Security
- The bundled `minimatch` (via `vscode-languageclient`) is raised to 11.0.9 or
  later, fixing CVE-2026-140006, CVE-2026-140007 and CVE-2026-140008 (one
  high, two medium) in the copy that ships inside the extension.
- Development tooling updated to drop outdated transitive `glob` copies and to
  pick up fixed `cross-spawn` (GHSA-ghv9-86vm-4v8m) and `terser`
  (GHSA-6jpm-p5cq-9q44). These are not shipped in the extension.

## [1.18.0] - 2026-11-28

Bundles the GoSQLX v1.18.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Changed
- **Faster language server**: the bundled server picks up the v1.18.0
  tokenizer and parser performance work, so diagnostics on large files are
  cheaper (about 29% less time on a 500 KB, 3,000-statement file).
- **Fewer false errors with the default dialect**: with the default
  `generic` setting (which uses the dialect-free parser), table functions in FROM (`FROM generate_series(1, 3) AS t(x)`), the
  `<->` operator, `INSERT INTO t AS u`, `FOR UPDATE ... LIMIT n` and
  `CREATE OR REPLACE FUNCTION ... AS $$ ... $$` no longer report syntax errors.
- **Error positions**: errors at the second word of a compound keyword (the
  `BY` of `GROUP BY`, the `JOIN` of `LEFT JOIN`) now point at that word.

### Fixed
- **Outline**: document symbol ranges use exact statement spans.

### Security
- Development dependencies updated to clear npm audit advisories (`glob` 14,
  `minimatch` 11, `@azure/msal-node` 7.2 via `@azure/identity` 4.14). No
  runtime dependencies were added; the only runtime change is a transitive
  bump of `@isaacs/nonrecursive-glob-match` (1.0.3 to 1.1.0).

## [1.17.0] - 2026-10-31

Bundles the GoSQLX v1.17.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Changed
- **Dialect-faithful parsing and formatting**: the bundled server picks up the
  v1.17.0 parser and formatter. Every statement of an 8-dialect real-world
  corpus now parses and formats without losing words; formatting keeps
  comments, optimizer hints, SQL Server `GO` lines, Oracle `/` lines and
  PostgreSQL `U&"..."` spellings. Some SQL that parsed before is now an error,
  for example a `GO` line inside a SQL Server statement or unquoted `top` as a
  SQL Server name; see the main CHANGELOG's Behavior changes.

### Fixed
- **Document sync**: the server advertises the standard `textDocumentSync`
  capability (it sent the non-standard `textDocumentSyncOptions`), so clients
  that follow the specification send open, change and close events.
- **Crash safety**: a malformed `Content-Length`, an out-of-range
  `didChange` range or a panic in a request handler or background diagnostics
  no longer stops the server.
- **Edits with non-ASCII text**: `didChange` character offsets are read as
  UTF-16 code units, and CRLF line endings are respected.
- **Unknown requests** are answered with `-32601` (MethodNotFound).
- **Outline**: the document outline no longer lists `GO` separators, and
  statements before a `GO` line no longer extend to the end of the file.

## [1.16.0] - 2026-10-22

Bundles the GoSQLX v1.16.0 language server. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Added
- **The `gosqlx.dialect` setting drives every feature**: diagnostics,
  formatting, document symbols, completion and hover use the selected dialect,
  and changing the setting restarts the language server automatically.
- **`gosqlx.dialect` offers all 11 dialects**: `generic`, `postgresql`, `mysql`,
  `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`,
  `redshift` and `clickhouse` (it offered 6).

### Changed
- **Semantic highlighting uses standard token types**: the non-standard
  `identifier` type is replaced by `variable` (table, column and alias names
  and quoted identifiers); comments and placeholders are now highlighted.
  Custom `editor.semanticTokenColorCustomizations` rules keyed on `identifier`
  must switch to `variable`.
- **Positions match the editor**: a tab counts as one column, and diagnostics
  for a token after a comment point at the token, not the comment.
- Under the `mysql` and `mariadb` dialects, `||` is parsed as logical OR.

### Fixed
- **Version reporting**: the bundled `gosqlx --version` and the language
  server's `serverInfo.version` now report the release version (1.16.0)
  instead of 1.14.0 and a hard-coded 1.0.0. (#846)

### Security
- markdown-it 14.3.3 in the extension's lockfile (build tooling).

## [1.15.0] - 2026-07-30

Bundles the GoSQLX v1.15.0 language server. The extension's own settings and
commands are unchanged. See the
[main CHANGELOG](https://github.com/ajitpratap0/GoSQLX/blob/main/CHANGELOG.md)
for the full list.

### Added
- **ClickHouse at 83/83 of the QA corpus**: `ARRAY JOIN`, scalar CTEs,
  `CREATE MATERIALIZED VIEW` with `ENGINE`/`TO`, numeric `SAMPLE` with
  `OFFSET`, and `LIMIT offset, count` no longer produce diagnostics.
- **Oracle**: `ROWNUM`/`ROWID`/`LEVEL`/`SYSDATE` pseudo-columns and
  `PIVOT`/`UNPIVOT` `IN` lists with `AS` aliases parse.
- Named `WINDOW` clauses and `EXTRACT(field FROM expr)` parse.

### Fixed
- **Document symbols** report each statement's real range instead of line 0
  to the end of the file.
- 37 more parser errors carry an error code and a source position, so their
  diagnostics show a code and point at the offending token.

### Security
- `brace-expansion` pinned to `^5.0.8` in the extension's lockfile (build
  tooling).

## [1.14.0] - 2026-04-12

### Added
- **Dialect-aware SQL formatting**: `transform.FormatSQLWithDialect()` renders TOP (SQL Server), FETCH FIRST (Oracle), or LIMIT per dialect
- **Snowflake dialect at 100%** of QA corpus (87/87): MATCH_RECOGNIZE, @stage, SAMPLE, QUALIFY, VARIANT colon-paths, time-travel, LATERAL FLATTEN, TRY_CAST, LIKE ANY/ALL
- **ClickHouse dialect at 83%** of QA corpus (69/83, up from 53%): nested column types, parametric aggregates, bare-bracket arrays, ORDER BY WITH FILL, CODEC, WITH TOTALS, LIMIT BY, SETTINGS/TTL
- **MariaDB dialect**: SEQUENCE DDL, temporal tables, CONNECT BY hierarchical queries
- **SQL transpilation**: MySQL to PostgreSQL, PostgreSQL to MySQL, PostgreSQL to SQLite via `gosqlx transpile` CLI
- **Live schema introspection**: PostgreSQL, MySQL, and SQLite loaders via `gosqlx.LoadSchema()`
- **DML Transform API**: SET clause and RETURNING clause transforms
- **30 linter rules** (expanded from 10): safety (L011-L015), performance (L016-L023), naming (L024-L030)
- **Optimization advisor**: OPT-009 through OPT-020 rules via `gosqlx optimize`
- **Query fingerprinting**: Normalize and SHA-256 hash SQL for deduplication
- **OpenTelemetry integration** sub-module with span instrumentation
- **GORM integration** sub-module with query metadata plugin
- New CLI subcommands: `transpile`, `optimize`, `stats`, `watch`, `action`
- SQL Server PIVOT/UNPIVOT parsing
- C binding coverage hardened from 18% to 93%

### Fixed
- Parsed SQL Server `TOP` clauses now render correctly in formatted output (previously silently dropped)
- MINUS consumed as alias fixed for Snowflake/Oracle set operations

### Security
- OpenTelemetry SDK upgraded to v1.43.0 (CVE-2026-39883)

## [1.13.0] - 2026-03-20

### Added
- **ClickHouse SQL dialect support** with 30+ keywords: PREWHERE, FINAL, GLOBAL IN/NOT IN
- **LSP semantic token provider** (`textDocument/semanticTokens/full`) with 6-type legend: keyword, identifier, number, string, operator, comment
- **LSP diagnostic debouncing** (300ms) prevents excessive re-parsing on rapid typing
- LSP document cleanup on `textDocument/didClose`
- Glama MCP registry integration with stdio transport support
- Sentry error monitoring on the website

### Changed
- `ParseFromModelTokens` is now the canonical parse entry point (positions always populated)
- Docker base image Go 1.25 to 1.26
- Next.js 16.1.6 to 16.1.7 (3 CVE fixes)
- Lighthouse Desktop: 100 Performance / 100 Accessibility / 100 SEO

### Deprecated
- `parser.Parse([]token.Token)` -- use `ParseFromModelTokens` instead
- `ParseFromModelTokensWithPositions` -- consolidated into `ParseFromModelTokens`

## [1.12.1] - 2026-03-15

### Changed
- Version aligned with GoSQLX core (1.12.1)

## [1.12.0] - 2026-03-15

### Changed
- Homepage URL updated to `https://gosqlx.dev`

## [1.11.1] - 2026-03-15

### Fixed
- Version aligned with GoSQLX core (1.11.1)

## [1.10.4] - 2026-03-14

### Fixed
- SQL formatting in VS Code now uses the full AST-based formatter

## [1.10.3] - 2026-03-14

### Fixed
- LSP server now accepts --stdio flag from vscode-languageclient
- Empty executablePath no longer triggers validation warning

## [1.10.2] - 2026-03-14

### Fixed
- Include vscode-languageclient in VSIX package (extension failed to activate)

## [1.10.1] - 2026-03-13

### Added
- **Bundled binary** — GoSQLX binary is now included in the extension package; no separate installation needed
- **Platform-specific packages** — optimized downloads for linux-x64, linux-arm64, darwin-x64, darwin-arm64, win32-x64
- **Smart binary resolution** — automatically uses bundled binary, falls back to user setting or PATH

### Changed
- Version aligned with GoSQLX core (1.10.1)
- `gosqlx.executablePath` default changed from `"gosqlx"` to `""` (empty = use bundled binary)
- Automated CI publishing via GitHub Actions on every GoSQLX release tag

## [0.1.0] - 2025-11-27

### Added
- Initial release of GoSQLX VS Code extension
- Real-time SQL validation via GoSQLX Language Server
- SQL syntax highlighting with comprehensive TextMate grammar
- SQL formatting with customizable options
  - Configurable indent size
  - Uppercase/lowercase keywords option
- Intelligent autocomplete for SQL keywords and functions
- Hover documentation for SQL keywords
- SQL analysis command for query complexity analysis
- Multi-dialect support (PostgreSQL, MySQL, SQL Server, Oracle, SQLite)
- Extension settings panel
- Command palette integration
- Context menu integration
- Status bar indicator
- Output channel for debugging

### Technical
- Language Server Protocol (LSP) client implementation
- TextMate grammar with patterns for:
  - Comments (line and block)
  - Strings (single, double, dollar-quoted, backtick)
  - Numbers (integer, float, hex)
  - Operators (comparison, arithmetic, JSON)
  - Keywords (DML, DDL, joins, window functions, CTEs)
  - Functions (aggregate, window, string, datetime, math, JSON, array)
  - Data types (PostgreSQL comprehensive list)
  - Parameters (positional and named)
