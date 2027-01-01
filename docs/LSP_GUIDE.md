# GoSQLX Language Server Protocol (LSP) Guide


## Table of Contents

1. [Overview](#overview)
2. [Quick Start](#quick-start)
3. [Starting the LSP Server](#starting-the-lsp-server)
4. [Supported Features](#supported-features)
5. [IDE Integration](#ide-integration)
6. [Error Codes](#error-codes)
7. [Configuration](#configuration)
8. [Performance](#performance)
9. [Troubleshooting](#troubleshooting)

---

## Overview

The GoSQLX Language Server Protocol (LSP) implementation provides real-time SQL validation, formatting, code completion, hover documentation, and code intelligence features for IDEs and text editors.

### Key Features

- **Real-time Diagnostics**: Syntax errors and optional SQL lint findings
- **Code Completion**: 100+ SQL keywords, functions, and 23 snippet templates
- **Hover Documentation**: Inline help for 70+ SQL keywords
- **Document Formatting**: Intelligent SQL formatting with configurable options
- **Document Symbols**: Navigation through SQL statements
- **Go to Definition, Find References and Rename**: For tables, views, table aliases and common table expressions in the open file
- **Signature Help**: Function parameter documentation for 15+ SQL functions
- **Code Actions**: Quick fixes for common SQL issues
- **Semantic Tokens**: Dialect-aware syntax highlighting powered by `pkg/highlight`
- **SQL Dialects**: One configurable dialect drives diagnostics, formatting, symbols, completion, hover and highlighting, and can change at runtime
- **Rate Limiting**: Protection against DoS (100 requests/sec)

---

## Quick Start

### Command Line

```bash
# Start LSP server on stdio
gosqlx lsp

# Start with debug logging
gosqlx lsp --log /tmp/gosqlx-lsp.log

# Verify installation
gosqlx lsp --help
```

### Within Go Code

```go
import "github.com/ajitpratap0/GoSQLX/pkg/lsp"

// Create stdio server
server := lsp.NewStdioServer(logger)
err := server.Run()
```

---

## Starting the LSP Server

### Standard Input/Output

The server communicates via LSP protocol on stdin/stdout:

```bash
# Start server
gosqlx lsp

# With logging for debugging
gosqlx lsp --log /tmp/gosqlx-lsp.log
```

### Process Lifecycle

```
1. Client connects via stdin/stdout
2. Client sends 'initialize' request
3. Server responds with capabilities
4. Client sends 'initialized' notification
5. Client sends document notifications (didOpen, didChange, etc.)
6. Server sends diagnostics and responses
7. Client sends 'shutdown' request
8. Client sends 'exit' notification
9. Server exits gracefully
```

---

## Supported Features

### 1. Text Document Synchronization

**Sync Mode**: Incremental (full and partial updates)

```json
{
  "method": "textDocument/didOpen",
  "params": {
    "textDocument": {
      "uri": "file:///path/to/query.sql",
      "languageId": "sql",
      "version": 1,
      "text": "SELECT * FROM users WHERE id = 1"
    }
  }
}
```

### 2. Diagnostics

**Severity Levels**:
- `1` = Error
- `2` = Warning
- `3` = Information
- `4` = Hint

**Document Limits**:
- Maximum 5MB per document
- Maximum 10MB per message

### 3. Code Completion

**Trigger Characters**: ` ` (space), `.` (dot), `(` (paren)

**Completion Types**:
- **Keywords**: SELECT, FROM, WHERE, JOIN, etc. (90+ keywords)
- **Functions**: Aggregate and window functions
- **Snippets**: 23 SQL pattern templates

**Available Snippets**:
| Snippet | Description |
|---------|-------------|
| `sel` | SELECT statement |
| `selall` | SELECT * FROM table |
| `seljoin` | SELECT with JOIN |
| `selleft` | SELECT with LEFT JOIN |
| `selgroup` | SELECT with GROUP BY |
| `ins` | INSERT statement |
| `upd` | UPDATE statement |
| `del` | DELETE statement |
| `cte` | Common Table Expression |
| `cterec` | Recursive CTE |
| `window` | Window function |
| `merge` | MERGE statement |
| `case` | CASE expression |

### 4. Hover Documentation

Markdown documentation for 70+ SQL keywords including:
- Clauses: SELECT, FROM, WHERE, GROUP BY, ORDER BY, HAVING
- Joins: JOIN, LEFT, RIGHT, INNER, OUTER, CROSS
- Operators: AND, OR, NOT, IN, BETWEEN, LIKE
- DDL: CREATE, DROP, ALTER, TRUNCATE
- Window functions: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD

### 5. Document Formatting

**Options**:
```json
{
  "tabSize": 2,
  "insertSpaces": true,
  "insertFinalNewline": true,
  "trimTrailingWhitespace": true
}
```

Formatting keeps comments and optimizer hints, in the configured dialect as
well as the default one: a comment inside a statement moves to the line above
it, and a `/*+ ... */` hint after a statement's first keyword stays in place.
When the AST formatter cannot place a document's hints, the server falls back to
the same basic line-by-line formatting it uses for SQL that does not parse.

### 6. Document Symbols

Lists all SQL statements with categorization:
- Method (DML: SELECT, INSERT, UPDATE, DELETE)
- Struct (DDL: CREATE, DROP, ALTER)

SQL Server `GO` batch separators do not appear in the outline, and a statement
before a `GO` line ends at that line instead of running to the end of the file.

### 7. Signature Help

**Trigger Characters**: `(` and `,`

Function documentation for:
- Aggregates: COUNT, SUM, AVG, MIN, MAX
- String: COALESCE, NULLIF, CAST, SUBSTRING, TRIM
- Window: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, NTILE

### 8. Code Actions

Quick fixes for common issues:
- Add missing semicolon
- Keyword case conversion

### 9. Go to Definition, Find References and Rename

`textDocument/definition`, `textDocument/references` and `textDocument/rename`
(with `textDocument/prepareRename`) work on the names in the open file:

| Name | Definition |
|------|------------|
| Table or view | Its `CREATE` statement, when the file has one |
| Table alias | Where the `FROM`, `JOIN`, `UPDATE`, `DELETE`, `INSERT` or `MERGE` gives the alias |
| Common table expression | Its name in the `WITH` clause |

```sql
WITH recent AS (SELECT * FROM orders)
SELECT r.id FROM recent r WHERE r.total > 100;
```

With the cursor on `r.id`, go to definition jumps to the alias after `recent`,
find references lists the alias and both uses, and renaming it changes all
three. The table `orders` has no `CREATE` in this file, so it has references but
no definition.

Names follow the rules of the configured dialect: scopes of subqueries and
`WITH` clauses, letter case, and quoting. A common table expression named like
a table hides that table only where the expression is visible. Quoted names keep
their quotes when they are renamed.

Rename checks the result before it changes anything. It is refused, with a
message that says why, when:
- the new name is a reserved word or not a valid name and is not quoted
- the new name is already used, or a reference would name something else
- the file has a possible use of the name that the server cannot be sure about,
  for example inside a procedure body. The message gives the line.
- the renamed SQL would have a syntax error that the file does not have now

Limits:
- Only the open file is searched. Renaming a table does not change other files
  or the database.
- Columns and column aliases (`SELECT total AS t`) are not covered.

### Semantic Tokens

`textDocument/semanticTokens/full` is powered by `pkg/highlight`, the same
classifier used by `gosqlx highlight`, so every dialect keyword and all line and
block comments are covered. The legend uses standard LSP token types:

| Token Type | Applies To |
|------------|-----------|
| `keyword` | SQL keywords (SELECT, FROM, WHERE, AND, etc.); TRUE/FALSE/NULL carry the `readonly` modifier |
| `function` | Function names in call position (`COUNT(*)`, `now()`) |
| `type` | Data types in type position (`VARCHAR(20)`, `x::int`, `CAST(x AS DATE)`) |
| `variable` | Table names, column names, aliases and quoted identifiers |
| `string` | String literals |
| `number` | Integer and float literals |
| `operator` | Operators (`=`, `<>`, `\|\|`, `->>`, `::`, etc.) |
| `comment` | SQL line and block comments |
| `parameter` | Placeholders and bind variables (`$1`, `?`, `:name`, `@var`) |

Positions are UTF-16 code units by default (UTF-8 bytes when the client negotiates `positionEncoding` `utf-8`, see below), and multi-line tokens (block
comments, multi-line strings) are split into one token per line. Editors that
support semantic tokens (VS Code, Neovim with nvim-lspconfig) use these types to
apply richer highlighting than TextMate grammars provide. See
[HIGHLIGHTING.md](HIGHLIGHTING.md) for the full category list.

Earlier builds used a non-standard `identifier` token type and reported quoted
identifiers as `string`. Custom highlight rules keyed on `identifier` (for
example Neovim's `@lsp.type.identifier`) must use `variable` instead.

### SQL Dialect

The server uses one SQL dialect for every feature. The client chooses it in
`initializationOptions` and can change it later without a restart:

```json
{ "dialect": "mysql" }
```

- `dialect` is a string and accepts `generic`, `postgresql`, `mysql`,
  `mariadb`, `sqlserver`, `oracle`, `sqlite`, `snowflake`, `bigquery`,
  `redshift`, `clickhouse` and `duckdb`, plus the aliases `postgres`, `pg`, `mssql`,
  `tsql`, `sql-server`, `sql_server`, `sqlite3`, `plsql`, `pl/sql`, `ch`, `bq`,
  `ansi` and `standard` (case and surrounding spaces are ignored;
  resolved by `keywords.ResolveDialect`).
- A missing, non-string or empty value uses `generic`. An unrecognised name
  also uses `generic` and shows a `window/showMessage` warning that lists the
  valid names.

#### Position encoding

`Position.Character` counts UTF-16 code units, the LSP default. A client that
lists `utf-8` in `capabilities.general.positionEncodings` gets
`capabilities.positionEncoding: "utf-8"` in the initialize result, and all
columns (diagnostics, symbols, edits, semantic tokens) are then UTF-8 byte
offsets.

What the dialect changes:

| Feature | Effect |
|---------|--------|
| Diagnostics | Documents are tokenized and parsed with the dialect's rules, so MySQL `LIMIT 5, 10` is valid under `mysql` but reported under `postgresql`, and `ILIKE` is reported under `mysql` |
| Formatting | Dialect-specific SQL is parsed and reformatted instead of falling back to whitespace-only formatting |
| Document symbols | Statements that only the dialect accepts appear in the outline |
| Definition, references and rename | Letter case, quoting and reserved words follow the dialect |
| Completion | The dialect's own keywords (for example MySQL `ZEROFILL`) are offered after the standard keywords |
| Hover | The dialect's own keywords show a short "MySQL-specific keyword" note |
| Semantic tokens | Keywords, quoting and literals are classified for the dialect (for example `"x"` is a string under `mysql`) |

Signature help and code actions do not depend on the dialect.

`generic`, the default, keeps the behaviour of earlier releases exactly: the
server parses with the library's default pipeline (PostgreSQL keyword rules,
no parser dialect). That pipeline is more permissive than an explicit dialect,
so, for example, `ILIKE` is accepted under `generic`.

#### Changing the Dialect at Runtime

Send `workspace/didChangeConfiguration` with the dialect under a `gosqlx`
section:

```json
{
  "jsonrpc": "2.0",
  "method": "workspace/didChangeConfiguration",
  "params": { "settings": { "gosqlx": { "dialect": "postgresql" } } }
}
```

- The value is validated exactly as in `initializationOptions`: a non-string,
  empty or unrecognised `dialect` switches to `generic`, so a live change and a
  restart with the same setting always agree.
- Settings without a `gosqlx.dialect` entry (including `"settings": null`)
  leave the dialect unchanged, so unrelated configuration changes are harmless.
- When the dialect changes, the server re-publishes diagnostics for every open
  document. If the client advertised
  `capabilities.workspace.semanticTokens.refreshSupport` in `initialize`, the
  server also sends a `workspace/semanticTokens/refresh` request so the editor
  re-requests highlighting. Other features read the dialect on each request.

The VS Code extension sends `gosqlx.dialect` as `initializationOptions.dialect`
and restarts the server when the dialect changes. Other clients can push the setting with
`workspace/didChangeConfiguration` or restart the server (in nvim-lspconfig,
`:LspRestart`).

Neovim with nvim-lspconfig, using the `gosqlx` config from
[Neovim](#neovim):

```lua
require('lspconfig').gosqlx.setup{
  init_options = { dialect = 'mysql' },
  settings = { gosqlx = { dialect = 'mysql' } },
}
```

Neovim's LSP client sends `settings` in `workspace/didChangeConfiguration`
right after initialization, and sending new settings later (for example with
`client.notify('workspace/didChangeConfiguration', { settings = ... })`)
switches the dialect live.

Any client sends the initial setting in the `initialize` request:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "processId": null,
    "rootUri": "file:///path/to/project",
    "capabilities": {},
    "initializationOptions": { "dialect": "postgresql" }
  }
}
```

### Format settings

`gosqlx.format.indentSize` (1 to 16) sets the indent and takes precedence over
the `tabSize` in a formatting request. When it is unset or `null`, `tabSize`
applies. Keywords are written in uppercase, or in lowercase when
`gosqlx.format.uppercaseKeywords` is `false`. Other clients can send both at startup in
`initializationOptions`, or at runtime in `workspace/didChangeConfiguration`
under `settings.gosqlx`:

```json
{"format": {"indentSize": 4, "uppercaseKeywords": false}}
```

### Lint profiles

Set `gosqlx.validation.enable` to `false` in VS Code to clear and stop all syntax
and lint diagnostics. Other clients can send `{"validation": {"enable": false}}` in
`initializationOptions`, or the same object under `settings.gosqlx` in
`workspace/didChangeConfiguration`.

Set `gosqlx.lintProfile` in VS Code to choose diagnostics for all SQL documents
in the window. Changing the profile rechecks open documents without a restart.

| Profile | Diagnostics |
| --- | --- |
| `off` (default) | Syntax errors only |
| `core` | Syntax errors and the ten style rules L001–L010 |
| `full` | Syntax errors and all 30 rules L001–L030, including safety, performance and naming |

Other clients can set `initializationOptions.lintProfile` alongside `dialect`
at startup, for example `{"dialect":"mysql","lintProfile":"core"}`. To change
the profile at runtime, send this notification.

```json
{
  "jsonrpc": "2.0",
  "method": "workspace/didChangeConfiguration",
  "params": { "settings": { "gosqlx": { "lintProfile": "full" } } }
}
```

Missing or invalid profile values keep the current profile. A single notification
can change both settings. The server republishes diagnostics once per open
document within the size limit and clears previous lint findings on `off`.
Syntax errors always take priority. Lint runs only after a successful parse
and uses the active dialect.

The `rules`, `ignore` and `default_severity` settings of the project's
[`.gosqlx.yml`](LINTING_RULES.md#configuration) apply to lint diagnostics as they do
to `gosqlx lint`. The server looks for the file in the workspace folder that
contains the document, then for `~/.gosqlx.yml` and `/etc/gosqlx.yml`; a document
outside every folder uses its own directory. A client that reports file changes
(`workspace/didChangeWatchedFiles`), as VS Code does, gets new diagnostics when
the file changes. If the file cannot be used, the server shows a warning and lints
without settings. The server takes the dialect and format settings from the
editor only.

A `-- gosqlx:ignore L016` comment silences a finding in the editor too. See
[Ignore Comments](LINTING_RULES.md#ignore-comments).

For example, `DELETE FROM users` reports error `L011` only with `full`.
Each finding has source `gosqlx`, the rule ID as its code and the rule's
severity. The range marks the character at the reported location in the
negotiated position encoding. Lint findings offer no automatic edits.

### Diagnostic Debouncing

Diagnostics are debounced 300ms per document URI. Rapid keystrokes no longer trigger
a full parse on every keystroke — the parser fires 300ms after the last change.
This improves performance in large SQL files and reduces flicker in the editor.

---

## IDE Integration

### Visual Studio Code

Install the official GoSQLX VSCode extension from the marketplace, or configure manually:

```json
{
  "gosqlx.enable": true,
  "gosqlx.executablePath": "",
  "[sql]": {
    "editor.defaultFormatter": "ajitpratap0.gosqlx",
    "editor.formatOnSave": true
  }
}
```

### Neovim

Using nvim-lspconfig:

```lua
require('lspconfig.configs').gosqlx = {
  default_config = {
    cmd = { 'gosqlx', 'lsp' },
    filetypes = { 'sql' },
    root_dir = function() return vim.fn.getcwd() end,
  },
}

require('lspconfig').gosqlx.setup{
  on_attach = function(client, bufnr)
    vim.keymap.set('n', 'K', vim.lsp.buf.hover, { noremap = true })
    vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, { noremap = true })
  end
}
```

### Emacs

Using lsp-mode:

```emacs-lisp
(lsp-register-client
 (make-lsp-client
  :new-connection (lsp-stdio-connection '("gosqlx" "lsp"))
  :major-modes '(sql-mode)
  :server-id 'gosqlx))

(add-hook 'sql-mode-hook #'lsp)
```

Using eglot:

```emacs-lisp
(add-to-list 'eglot-server-programs
             '(sql-mode . ("gosqlx" "lsp")))

(add-hook 'sql-mode-hook #'eglot-ensure)
```

### Sublime Text

```json
{
  "lsp_servers": {
    "gosqlx": {
      "command": ["gosqlx", "lsp"],
      "languages": [
        {
          "languageId": "sql",
          "scopes": ["source.sql"],
          "syntaxes": ["Packages/SQL/SQL.sublime-syntax"]
        }
      ]
    }
  }
}
```

---

## Error Codes

### Tokenizer Errors (E1xxx)

| Code | Name | Description |
|------|------|-------------|
| E1001 | Unexpected Character | Invalid character in SQL |
| E1002 | Unterminated String | Unclosed string literal |
| E1003 | Invalid Number | Malformed numeric literal |
| E1004 | Invalid Operator | Incorrect operator sequence |
| E1005 | Invalid Identifier | Bad table/column name |
| E1006 | Input Too Large | Document exceeds 5MB |
| E1007 | Token Limit | Too many tokens |
| E1008 | Tokenizer Panic | Internal tokenizer error |

### Parser Errors (E2xxx)

| Code | Name | Description |
|------|------|-------------|
| E2001 | Unexpected Token | Token not expected here |
| E2002 | Expected Token | Missing required token |
| E2003 | Missing Clause | Required clause missing |
| E2004 | Invalid Syntax | General syntax error |
| E2005 | Incomplete Statement | Statement cuts off |
| E2006 | Invalid Expression | Expression syntax error |
| E2007 | Recursion Depth | Nesting too deep |
| E2008-E2012 | Various | Unsupported features |

### Semantic Errors (E3xxx)

| Code | Name | Description |
|------|------|-------------|
| E3001 | Undefined Table | Table not found |
| E3002 | Undefined Column | Column not found |
| E3003 | Type Mismatch | Incompatible types |
| E3004 | Ambiguous Column | Column reference unclear |

---

## Configuration

### Server Capabilities

```json
{
  "capabilities": {
    "textDocumentSync": {
      "openClose": true,
      "change": 2,
      "save": {"includeText": true}
    },
    "completionProvider": {
      "triggerCharacters": [" ", ".", "("]
    },
    "hoverProvider": true,
    "documentFormattingProvider": true,
    "documentSymbolProvider": true,
    "definitionProvider": true,
    "referencesProvider": true,
    "renameProvider": {"prepareProvider": true},
    "signatureHelpProvider": {
      "triggerCharacters": ["(", ","]
    },
    "codeActionProvider": {
      "codeActionKinds": ["quickfix"]
    }
  }
}
```

### Protocol Error Handling

Unknown request methods return JSON-RPC error `-32601` (`MethodNotFound`).
The server logs malformed `Content-Length` headers and invalid JSON, then
continues processing subsequent well-framed messages. Invalid input does not
require restarting the server.

The `Content-Length` header name is matched case-insensitively. All
messages count toward the rate limit (100 per second): a request over it is
answered with a JSON-RPC error, a notification over it is dropped. Diagnostic, symbol and code-action columns
are UTF-16 code units. A negative hover, completion or signature-help position
returns an empty result. `documentSymbol` `detail` for statements without a
dedicated label is the statement kind (for example `BEGIN TRY`), never a Go
type name.

Incremental `textDocument/didChange` ranges use UTF-16 positions. Negative
positions are rejected; positions beyond a line or the document are clamped
to its end, and reversed ranges have their endpoints swapped. The server
continues serving requests after these changes.

### Server Limits

| Limit | Value |
|-------|-------|
| Max Message Size | 10 MB |
| Max Document Size | 5 MB |
| Rate Limit | 100 req/sec |
| Request Timeout | 30 seconds |

---

## Performance

The server parses the open document again after each change, so the size of the file decides how fast it responds. If a large file feels slow:

- Split it into smaller files. Documents over the size limit above are not analyzed.
- Set the dialect, so that dialect-specific syntax is not reported as an error.
- Start the server with `gosqlx lsp --log /tmp/lsp.log` and look for slow or rate-limited requests.

For the speed of the parser itself, see the [benchmarks page](https://gosqlx.dev/benchmarks/).

---

## Troubleshooting

### Server Won't Start

```bash
# Check installation
which gosqlx

# Reinstall if needed
go install github.com/ajitpratap0/GoSQLX/cmd/gosqlx@latest

# Test with logging
gosqlx lsp --log /tmp/test.log
cat /tmp/test.log
```

### IDE Can't Connect

```bash
# Verify gosqlx command exists
command -v gosqlx

# Test LSP protocol
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | gosqlx lsp
```

### No Diagnostics

1. Verify document is under 5MB
2. Check for syntax errors preventing parsing
3. Enable logging: `gosqlx lsp --log /tmp/lsp.log`
4. Check log for diagnostic messages

### Debug Mode

```bash
# Enable detailed logging
gosqlx lsp --log /tmp/gosqlx-lsp.log

# Monitor real-time
tail -f /tmp/gosqlx-lsp.log | grep -E "Initialize|Document|Diagnostic"
```

---

## Resources

- **Repository**: https://github.com/ajitpratap0/GoSQLX
- **Issues**: https://github.com/ajitpratap0/GoSQLX/issues
- **Discussions**: https://github.com/ajitpratap0/GoSQLX/discussions
- **LSP Specification**: https://microsoft.github.io/language-server-protocol/
