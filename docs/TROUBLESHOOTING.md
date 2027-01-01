# GoSQLX Troubleshooting Guide

## Common Issues

### Issue: "panic: runtime error: invalid memory address or nil pointer dereference"

**Symptom:** Application crashes when processing SQL

**Cause:** Not properly handling returned objects from pools

**Solution:**
```go
// WRONG - May cause panic
func BadExample() {
    var tkz *tokenizer.Tokenizer
    tokens, _ := tkz.Tokenize([]byte("SELECT * FROM users")) // PANIC!
}

// CORRECT - Always get from pool
func GoodExample() {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)
    tokens, _ := tkz.Tokenize([]byte("SELECT * FROM users"))
}
```

### Issue: "Resource leak detected"

**Symptom:** Memory usage grows over time

**Cause:** Not returning pooled objects

**Solution:**
```go
// WRONG - Leaks resources
func LeakyFunction(sql string) error {
    tkz := tokenizer.GetTokenizer()
    // Missing: defer tokenizer.PutTokenizer(tkz)
    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        return err // Tokenizer never returned!
    }
    return nil
}

// CORRECT - Always use defer
func FixedFunction(sql string) error {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)
    tokens, _ := tkz.Tokenize([]byte(sql))
    _ = tokens
    return nil
}
```

### Issue: "Concurrent map read and write"

**Symptom:** Race condition detected

**Cause:** Sharing tokenizer instances across goroutines

**Solution:**
```go
// WRONG - Shared tokenizer
func ConcurrentBad(queries []string) {
    tkz := tokenizer.GetTokenizer() // Shared!
    defer tokenizer.PutTokenizer(tkz)
    
    var wg sync.WaitGroup
    for _, sql := range queries {
        wg.Add(1)
        go func(q string) {
            defer wg.Done()
            tokens, _ := tkz.Tokenize([]byte(q)) // RACE!
        }(sql)
    }
    wg.Wait()
}

// CORRECT - Each goroutine gets its own
func ConcurrentGood(queries []string) {
    var wg sync.WaitGroup
    for _, sql := range queries {
        wg.Add(1)
        go func(q string) {
            defer wg.Done()
            
            tkz := tokenizer.GetTokenizer() // Own instance
            defer tokenizer.PutTokenizer(tkz)
            
            tokens, _ := tkz.Tokenize([]byte(q))
        }(sql)
    }
    wg.Wait()
}
```

## Feature Issues

### LSP Server Issues

#### Issue: LSP Server Not Starting

**Symptom:** `gosqlx lsp` exits immediately or seems to hang

The server talks over standard input and output. It opens no network port, and it prints nothing while it waits for an editor to send a request, so a terminal that shows no output is normal.

**Diagnosis:**
```bash
# Is the right binary on PATH?
which gosqlx
gosqlx --version

# Write a log, then look at it while the editor connects
gosqlx lsp --log /tmp/gosqlx-lsp.log
```

If the server exits at once, check that the log path is writable.

**Embedding the server in a Go program:**
```go
import (
    "log"
    "os"

    "github.com/ajitpratap0/GoSQLX/pkg/lsp"
)

func StartLSPServer() {
    logger := log.New(os.Stderr, "gosqlx-lsp: ", log.LstdFlags)
    if err := lsp.NewStdioServer(logger).Run(); err != nil {
        logger.Fatalf("LSP server stopped: %v", err)
    }
}
```

#### Issue: IDE Not Connecting to LSP Server

**Symptom:** No diagnostics, hover, or completion in IDE

**Common Causes:**
1. LSP client not configured correctly
2. Server not in PATH
3. Wrong command or arguments

**Solutions:**

**VS Code Configuration (.vscode/settings.json):**
Install the GoSQLX extension first. It includes the server and accepts these settings:
```json
{
  "gosqlx.enable": true,
  "gosqlx.dialect": "postgresql",
  "gosqlx.trace.server": "verbose"
}
```

Set `gosqlx.executablePath` only if you want the extension to use another `gosqlx` binary.

**Neovim Configuration (init.lua):**
```lua
local lspconfig = require('lspconfig')
local configs = require('lspconfig.configs')

-- Define gosqlx LSP
if not configs.gosqlx then
  configs.gosqlx = {
    default_config = {
      cmd = {'gosqlx', 'lsp'},
      filetypes = {'sql'},
      root_dir = lspconfig.util.root_pattern('.gosqlx.yml', '.git'),
      settings = {},
    },
  }
end

-- Setup gosqlx LSP
lspconfig.gosqlx.setup{}
```

**Troubleshooting Steps:**
```bash
# 1. Verify gosqlx is in PATH
which gosqlx
gosqlx --version

# 2. Test LSP manually
gosqlx lsp --log /tmp/lsp-debug.log

# 3. Check IDE LSP client logs
# VS Code: Output > Language Server Protocol
# Neovim: :LspLog
```

#### Issue: Diagnostics Not Appearing

**Symptom:** Errors in SQL but no diagnostics shown in IDE

**Common Causes:**
1. The file is not recognized as SQL
2. The file is larger than the server's 5 MB document limit
3. The dialect is wrong, so an error is accepted or valid SQL is rejected

**Solutions:**

Check the language mode of the file in the editor, and set the dialect in the [editor settings](LSP_GUIDE.md#sql-dialect). The server reports parse errors by default. Set `gosqlx.lintProfile` to `core` or `full` to add lint diagnostics for valid SQL. It takes the lint settings, but not the dialect, from the [`.gosqlx.yml`](LINTING_RULES.md#configuration) of the workspace folder. A disabled rule or an ignored file shows no lint diagnostics.

**Verify Diagnostics Programmatically:**

To reproduce a syntax diagnostic, use the same recovering parser.
```go
import (
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func CheckDiagnostics(sqlContent string) {
    // ParseWithRecovery is what the LSP server uses to build diagnostics
    _, errs := gosqlx.ParseWithRecovery(sqlContent)
    for _, err := range errs {
        log.Printf("parse error: %v", err)
    }
}
```

#### Issue: High Memory Usage with Large Files

**Symptom:** The LSP server uses a lot of memory with large SQL files

The server parses the whole document again after each change, so memory use follows the size of the open files. Split very large files, and close the ones you are not editing. Documents over 5 MB are not analyzed.

The parser's own limits (`parser.MaxRecursionDepth`, `tokenizer.MaxTokens`) are fixed constants, not settings. See [Complex Nested Query Parsing](#issue-complex-nested-query-parsing).

#### Issue: Hover Information Not Displaying

**Symptom:** Nothing is shown when you hover over SQL

The server has hover text for SQL keywords, not for table or column names. If keywords show nothing either:

1. Check that diagnostics work in the same file. If they do not, the editor is not connected to the server.
2. Check that hover is turned on in the editor.
3. Set the dialect, so that its own keywords are recognized.

### Linter Issues

#### Issue: Auto-Fix Not Working

**Symptom:** Running `gosqlx lint --auto-fix` doesn't modify files

**Common Causes:**
1. Rule doesn't support auto-fix
2. File permissions prevent writing
3. Syntax errors prevent parsing

**Diagnosis:**

The CLI fixes only the findings that have one safe correction: those of L001, L002, L003, L006, L007, L008 and L010, L021 with `--profile full`, and L009 when `as: explicit` is set. See the [Linting Rules reference](LINTING_RULES.md) for the full list of rules and which ones are auto-fixable. Violations from other rules, for example L004 (Indentation Depth) and L005 (Long Lines), are reported but never rewritten.

**Solutions:**
```bash
# Solution 1: Verify file permissions
ls -l query.sql
chmod 644 query.sql  # Ensure writable

# Solution 2: Check for syntax errors first
gosqlx validate query.sql
# Fix syntax errors before linting

# Solution 3: Enable verbose mode
gosqlx lint --auto-fix --verbose query.sql

# Solution 4: Run auto-fix without verbose output
gosqlx lint --auto-fix query.sql
```

**Programmatic Auto-Fix:**

Auto-fix is a method of each rule: `Rule.CanAutoFix()` reports support and `Rule.Fix(content, violations)` returns the corrected text.

```go
import (
    "os"

    "github.com/ajitpratap0/GoSQLX/pkg/linter"
    "github.com/ajitpratap0/GoSQLX/pkg/linter/rules/whitespace"
)

func AutoFixFile(filename string) error {
    content, err := os.ReadFile(filename)
    if err != nil {
        return err
    }

    rule := whitespace.NewTrailingWhitespaceRule()
    l := linter.New(rule)

    result := l.LintString(string(content), filename)
    if result.Error != nil {
        return result.Error
    }

    fixed := string(content)
    if rule.CanAutoFix() && len(result.Violations) > 0 {
        fixed, err = rule.Fix(fixed, result.Violations)
        if err != nil {
            return err
        }
    }

    return os.WriteFile(filename, []byte(fixed), 0644)
}
```

#### Issue: Lint Returns an Error for Invalid SQL

**Symptom:** `gosqlx.Lint` or `gosqlx.LintWithDialect` returns a non-nil error
together with a result, or `gosqlx lint` exits 1 although no style rule fired.

**Cause:** SQL that does not
tokenize or parse is reported as an error instead of an empty, clean-looking
result. The error wraps `gosqlx.ErrTokenize` or `gosqlx.ErrSyntax`, and the
returned `*LintResult` still holds the violations of the text and token rules.
The CLI prints the syntax error and exits 1.

**Solution:** Check the error before treating an empty `Violations` list as clean:

```go
res, err := gosqlx.Lint(sql)
switch {
case errors.Is(err, gosqlx.ErrSyntax), errors.Is(err, gosqlx.ErrTokenize):
    return fmt.Errorf("invalid SQL: %w", err) // res may still list text-rule violations
case err != nil:
    return err
}
for _, v := range res.Violations {
    fmt.Println(v.Rule, v.Message)
}
```

When you use `pkg/linter` directly, `linter.FileResult` carries the same
information in `TokenizeError` and `ParseError`; `SyntaxError()` returns
whichever is set.

#### Issue: Rules Not Detecting Violations

**Symptom:** Expected violations not reported by linter

**Common Causes:**
1. Rule disabled in configuration
2. Severity threshold filters out violations
3. Rule pattern doesn't match SQL dialect

**Diagnosis:**
```bash
# Compare the default style checks with the full set.
gosqlx lint query.sql
gosqlx lint --profile full query.sql
```

The default `core` profile runs L001-L010. Choose `--profile full` to include safety, performance and naming checks (L011-L030). See [Linting Rules](LINTING_RULES.md).

**Solutions:**
```yaml
# .gosqlx.yml
rules:
  L001:
    enabled: true
    severity: warning
  L005:
    enabled: true
    params:
      max_length: 120
  L011:
    enabled: true
    severity: error
ignore:
  - "migrations/*.sql"
default_severity: warning
```

Rule IDs are `L001` to `L030`; severities are `error`, `warning` and `info`. An unknown rule ID, parameter or key (for example a `linter:` wrapper) has no effect and is a warning, which `gosqlx lint` prints on stderr. A comment such as `-- gosqlx:ignore L011` silences a finding too: look for "Silenced by comments" in the output.

**Test Rule Detection:**
```go
func TestRuleDetection(sql string, rule linter.Rule) {
    l := linter.New(rule)

    result := l.LintString(sql, "inline.sql")

    if len(result.Violations) == 0 {
        log.Printf("Rule %s: No violations detected", rule.ID())
    } else {
        for _, v := range result.Violations {
            log.Printf("Rule %s: Line %d - %s",
                v.Rule, v.Location.Line, v.Message)
        }
    }
}
```

#### Issue: Configuration Not Loading

**Symptom:** Custom linter config ignored, defaults used instead

**Common Causes:**
1. Config file in wrong location
2. Invalid YAML syntax
3. Wrong config file name
4. Config file not in project root

**Diagnosis:**

`gosqlx lint` loads `.gosqlx.yml` like the other commands (a broken file is an error, and `validate.dialect` is the default dialect), then runs the selected rules (L001-L010 by default or L001-L030 with `--profile full`) with its own flags (`--max-length`, `--auto-fix`, `--fail-on-warn`, `--dialect`, `--security`). It applies the `rules`, `ignore` and `default_severity` settings to them. Check the file and read its warnings with `gosqlx config validate`.

```bash
# Validate YAML syntax
yamllint .gosqlx.yml
```

**Solutions:**
```go
import (
    "errors"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/linter"
    "github.com/ajitpratap0/GoSQLX/pkg/linter/config"
)

func NewConfiguredLinter(allRules []linter.Rule) (*linter.Linter, error) {
    // LoadDefault walks up from the working directory looking for .gosqlx.yml
    cfg, err := config.LoadDefault()
    if errors.Is(err, config.ErrNotFound) {
        return linter.New(allRules...), nil // no config: built-in defaults
    }
    if err != nil {
        return nil, err
    }
    for _, w := range cfg.Warnings {
        log.Printf("config warning: %s", w)
    }

    // Load(path) reads an explicit file instead:
    //   cfg, err := config.Load("ci/.gosqlx.yml")
    rules := cfg.Apply(allRules)
    return linter.NewWithIgnore(cfg, rules...), nil
}
```

A valid file uses the top-level keys `rules`, `ignore` and `default_severity`:
```yaml
rules:
  L001:
    enabled: true
  L011:
    enabled: false
ignore:
  - "vendor/**"
default_severity: warning
```

#### Issue: Performance Degradation with Many Rules

**Symptom:** Linting very slow with all 30 rules enabled

**Solutions:**

Pass only the rules you need to `linter.New(...)`, or disable rules in `.gosqlx.yml` and filter with `cfg.Apply(rules)`:
```yaml
# .gosqlx.yml
rules:
  L011:
    enabled: false
  L016:
    enabled: false
```

**Benchmark Linter:**
```go
import "testing"

func BenchmarkLinter(b *testing.B) {
    sql := `SELECT * FROM users WHERE id = 1`
    l := linter.New(whitespace.NewTrailingWhitespaceRule())

    b.ResetTimer()
    for i := 0; i < b.N; i++ {
        _ = l.LintString(sql, "bench.sql")
    }
}

// Run: go test -bench=BenchmarkLinter -benchmem
```

### Security Scanner Issues

#### Issue: False Positives on UNION Queries

**Symptom:** A legitimate UNION query is reported

The scanner cannot know whether a UNION was written by you or injected. It is meant for SQL that contains user input. Do not scan fixed queries from your own code, and pass user input as query parameters.

If you have to scan mixed input, filter the findings by pattern and severity:
```go
import "github.com/ajitpratap0/GoSQLX/pkg/sql/security"

func SeriousFindings(sql string) []security.Finding {
    var kept []security.Finding
    for _, f := range security.NewScanner().ScanSQL(sql).Findings {
        if f.Pattern == security.PatternUnionGeneric {
            continue // expected in our reports
        }
        kept = append(kept, f)
    }
    return kept
}
```

To report only findings at or above one severity, use `security.NewScannerWithSeverity(security.SeverityHigh)`.

#### Issue: Pattern Detection Missing Obfuscated Injections

**Symptom:** The scanner does not report an injection attempt

The scanner matches known patterns, so an unusual attack can pass. A clean result does not prove that a query is safe. Use [parameterized queries](SECURITY.md) as the real protection.

Two steps raise the chance of detection:

- Scan the text with `ScanSQL` and the parsed tree with `Scan`. Each finds patterns the other cannot see.
- Reject input that does not parse. Broken quoting often fails there.

```go
func CheckInput(sql string) error {
    tree, err := gosqlx.Parse(sql)
    if err != nil {
        return fmt.Errorf("invalid SQL: %w", err)
    }
    scanner := security.NewScanner()
    if scanner.ScanSQL(sql).HasHighOrAbove() || scanner.Scan(tree).HasHighOrAbove() {
        return fmt.Errorf("possible SQL injection")
    }
    return nil
}
```

#### Issue: Performance Impact on Large Codebases

**Symptom:** Security scanning slows down a CI pipeline

The scanner has no settings in `.gosqlx.yml`. Scan only the files that changed, or only the directories that hold SQL built from user input:
```go
func ScanFiles(files []string) error {
    scanner := security.NewScanner()
    for _, file := range files {
        content, err := os.ReadFile(file)
        if err != nil {
            return err
        }
        if scanner.ScanSQL(string(content)).HasHighOrAbove() {
            return fmt.Errorf("security issue in %s", file)
        }
    }
    return nil
}
```

### Parser Issues

#### Issue: LATERAL JOIN Parsing Problems

**Symptom:** LATERAL JOIN queries fail to parse or produce incorrect AST

**Common Causes:**
1. LATERAL keyword not recognized in JOIN context
2. Subquery after LATERAL not properly parsed
3. Correlated references not validated

**Diagnosis:**
```bash
# Test LATERAL JOIN parsing
echo "SELECT u.name, r.order_date FROM users u,
LATERAL (SELECT * FROM orders WHERE user_id = u.id LIMIT 3) r" | \
gosqlx parse --format json
```

**Working Examples:**
```sql
-- Simple LATERAL JOIN
SELECT u.name, r.order_date
FROM users u,
LATERAL (SELECT * FROM orders WHERE user_id = u.id ORDER BY order_date DESC LIMIT 3) r;

-- LATERAL with explicit JOIN syntax
SELECT u.name, r.total
FROM users u
CROSS JOIN LATERAL (
    SELECT SUM(amount) as total
    FROM orders
    WHERE user_id = u.id
) r;

-- Multiple LATERAL joins
SELECT u.name, o.order_count, p.product_count
FROM users u
LEFT JOIN LATERAL (
    SELECT COUNT(*) as order_count FROM orders WHERE user_id = u.id
) o ON true
LEFT JOIN LATERAL (
    SELECT COUNT(*) as product_count FROM products WHERE seller_id = u.id
) p ON true;
```

**Troubleshooting:**
```go
func TestLateralJoinParsing(sql string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        log.Printf("Tokenization failed: %v", err)
        return
    }

    // Check for LATERAL token
    hasLateral := false
    for _, t := range tokens {
        if strings.ToUpper(t.Token.Value) == "LATERAL" {
            hasLateral = true
            log.Printf("Found LATERAL at line %d, col %d",
                t.Start.Line, t.Start.Column)
        }
    }

    if !hasLateral {
        log.Println("LATERAL keyword not found - may not be tokenized correctly")
    }

    // Parse
    p := parser.NewParser()
        defer p.Release()
    p := parser.NewParser()
    astTree, err := p.ParseFromModelTokens(tokens)
    if err != nil {
        log.Printf("Parse failed: %v", err)
        return
    }
    defer ast.ReleaseAST(astTree)

    log.Printf("Successfully parsed LATERAL JOIN with %d statements",
        len(astTree.Statements))
}
```

#### Issue: JSON Operator Parsing

**Symptom:** PostgreSQL JSON operators (`->`, `->>`, `#>`, `@>`, etc.) not parsed correctly

**Common Causes:**
1. Operator tokenized as separate tokens
2. Operator precedence incorrect
3. Expression tree structure invalid

**Working Examples:**
```sql
-- JSON extraction operators
SELECT data->>'name' AS name FROM users;
SELECT data->'address'->>'city' AS city FROM users;

-- JSON path operators
SELECT data#>'{address,city}' AS city FROM users;
SELECT data#>>'{contact,email}' AS email FROM users;

-- JSON containment operators
SELECT * FROM products WHERE attributes @> '{"color": "red"}';
SELECT * FROM users WHERE profile <@ '{"verified": true}';

-- JSON existence operators
SELECT * FROM users WHERE profile ? 'email';
SELECT * FROM users WHERE tags ?| array['admin', 'moderator'];
SELECT * FROM users WHERE permissions ?& array['read', 'write'];

-- JSON deletion operator
SELECT data - 'password' FROM users;
SELECT data #- '{address,street}' FROM users;
```

**Diagnosis:**
```go
func TestJSONOperatorParsing(sql string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        log.Printf("Tokenization failed: %v", err)
        return
    }

    // Check JSON operators
    jsonOps := []string{"->", "->>", "#>", "#>>", "@>", "<@", "?", "?|", "?&", "#-"}
    for _, t := range tokens {
        for _, op := range jsonOps {
            if t.Token.Value == op {
                log.Printf("Found JSON operator %s at line %d, col %d",
                    op, t.Start.Line, t.Start.Column)
            }
        }
    }
}
```

#### Issue: Complex Nested Query Parsing

**Symptom:** Deeply nested queries fail with "recursion depth limit" error

**Common Cause:** The parser hits its recursion limit. `parser.MaxRecursionDepth`
is 100 and, like the tokenizer's `MaxTokens` (1,000,000 tokens per input,
comments included) and `MaxInputSize` (10 MB), it is a compile-time constant:
there is no config key and no setter (`SetMaxRecursionDepth` and `SetMaxTokens`
do not exist). The limits protect the process from stack exhaustion and
runaway memory on hostile input.

**Solutions:**

- Flatten the query. Replace deeply nested derived tables with CTEs (see
  below); each CTE parses at a shallow depth.
- For input over the token or size limit, split it into statements and parse
  them one at a time. Each statement gets its own budget:

```go
import (
    "fmt"
    "strings"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func ParseLargeScript(script string) error {
    for i, stmt := range gosqlx.SplitStatements(script, "postgresql") {
        if strings.TrimSpace(stmt) == "" {
            continue
        }
        if _, err := gosqlx.Parse(stmt); err != nil {
            return fmt.Errorf("statement %d: %w", i+1, err)
        }
    }
    return nil
}
```

`gosqlx validate` checks the [file size limit](CLI_GUIDE.md#file-size-limits) before parsing. If a file passes that check but exceeds the token limit, the CLI retries one statement at a time. This retry cannot bypass the file size limit.

`SplitStatements` keeps compound
statements whole: a `BEGIN ... END` body of a trigger, procedure or function,
`CASE ... END`, T-SQL `BEGIN TRY` and Oracle `DECLARE` sections are not cut at an
inner `;`. Client batch separators are honoured and removed from the output: a
line holding only `GO [n]` for `sqlserver`, `DELIMITER` for `mysql` and
`mariadb`, and a line holding only `/` for `oracle`. Pass the script's dialect so
that these rules and the dialect's string escapes apply. If a script's blocks
do not balance, the splitter falls back to plain `;` splitting.

**Refactor Complex Query:**
```sql
-- Instead of deep nesting:
SELECT * FROM (
    SELECT * FROM (
        SELECT * FROM (
            SELECT * FROM users WHERE active = true
        ) a WHERE created_at > '2024-01-01'
    ) b WHERE email LIKE '%@example.com'
) c WHERE id > 100;

-- Use CTEs for better readability and parsing:
WITH active_users AS (
    SELECT * FROM users WHERE active = true
),
recent_users AS (
    SELECT * FROM active_users WHERE created_at > '2024-01-01'
),
example_users AS (
    SELECT * FROM recent_users WHERE email LIKE '%@example.com'
)
SELECT * FROM example_users WHERE id > 100;
```

#### Issue: DISTINCT ON Parsing

**Symptom:** PostgreSQL DISTINCT ON clause not recognized

**Working Example:**
```sql
-- DISTINCT ON with proper syntax
SELECT DISTINCT ON (dept_id) dept_id, name, salary
FROM employees
ORDER BY dept_id, salary DESC;

-- Multiple columns in DISTINCT ON
SELECT DISTINCT ON (region, product_id) region, product_id, sale_date, amount
FROM sales
ORDER BY region, product_id, sale_date DESC;
```

#### Issue: FILTER Clause Parsing

**Symptom:** Aggregate FILTER clause not parsed correctly

**Working Examples:**
```sql
-- FILTER with COUNT
SELECT COUNT(*) FILTER (WHERE status = 'active') AS active_count
FROM users;

-- FILTER with multiple aggregates
SELECT
    COUNT(*) FILTER (WHERE status = 'active') AS active,
    COUNT(*) FILTER (WHERE status = 'inactive') AS inactive,
    SUM(amount) FILTER (WHERE type = 'credit') AS total_credits
FROM transactions;

-- FILTER in window functions
SELECT
    name,
    COUNT(*) FILTER (WHERE status = 'completed')
        OVER (PARTITION BY dept_id) AS dept_completed
FROM tasks;
```

#### Issue: RETURNING Clause Parsing

**Symptom:** RETURNING clause in INSERT/UPDATE/DELETE not recognized

**Working Examples:**
```sql
-- RETURNING with INSERT
INSERT INTO users (name, email)
VALUES ('John Doe', 'john@example.com')
RETURNING id, created_at;

-- RETURNING with UPDATE
UPDATE products
SET price = price * 1.1
WHERE category = 'Electronics'
RETURNING id, name, price;

-- RETURNING with DELETE
DELETE FROM sessions
WHERE expired_at < NOW()
RETURNING user_id, session_id;

-- RETURNING with multiple columns and expressions
INSERT INTO orders (user_id, amount)
VALUES (123, 99.99)
RETURNING id, amount * 1.1 AS amount_with_tax, NOW() AS created_at;
```

## Error Codes Reference

### Tokenizer Errors (E1xxx)

**E1001 - Unexpected Character**
```
Error E1001 at line 1, column 5: unexpected character: #
```
- **Cause:** Invalid character in SQL
- **Fix:** Use standard SQL syntax, quote special characters

**E1002 - Unterminated String**
```sql
-- WRONG
SELECT * FROM users WHERE name = 'John;

-- CORRECT
SELECT * FROM users WHERE name = 'John''s Pizza';
```

**E1003 - Invalid Number**
- **Cause:** Malformed numeric literal (e.g., `1.2.3`, `1e2e3`)
- **Fix:** Use valid numeric formats

**E1004 - Invalid Operator**
- **Cause:** Invalid operator sequence
- **Fix:** Check operator syntax for your SQL dialect

**E1005 - Invalid Identifier**
- **Cause:** Malformed identifier (e.g., unclosed quotes)
- **Fix:** Ensure all quoted identifiers are properly closed

**E1006 - Input Too Large**
- **Cause:** SQL input exceeds size limits (DoS protection)
- **Fix:** Split the input into smaller statements (the 10 MB limit is a constant)

**E1007 - Token Limit Reached**
- **Cause:** Too many tokens generated (DoS protection)
- **Fix:** Split the input into smaller statements; the 1,000,000 token limit is a constant (see `gosqlx.SplitStatements`)

**E1008 - Tokenizer Panic**
- **Cause:** Internal tokenizer error (recovered panic)
- **Fix:** Report bug with SQL that triggers this

### Parser Errors (E2xxx)

**E2001 - Unexpected Token**
```
Error E2001 at line 1, column 15: unexpected token: LIMIT
```
- **Cause:** Token not valid in current context
- **Fix:** Check SQL syntax, verify keyword order

**E2002 - Expected Token**
```
Error E2002 at line 1, column 20: expected FROM but got WHERE
```
- **Fix:** Add missing required keyword

**E2003 - Missing Clause**
- **Cause:** Required SQL clause missing (e.g., SELECT without FROM)
- **Fix:** Add required clause

**E2004 - Invalid Syntax**
- **Cause:** General syntax error
- **Fix:** Review SQL syntax for your dialect

**E2005 - Incomplete Statement**
- **Cause:** Statement ends unexpectedly
- **Fix:** Complete the SQL statement

**E2006 - Invalid Expression**
- **Cause:** Expression syntax error
- **Fix:** Check expression syntax (operators, parentheses)

**E2007 - Recursion Depth Limit**
- **Cause:** Query too deeply nested (DoS protection)
- **Fix:** Simplify nested expressions

**E2008 - Unsupported Data Type**
- **Cause:** Data type not yet supported
- **Fix:** Use supported data type or report feature request

**E2009 - Unsupported Constraint**
- **Cause:** Constraint type not supported
- **Fix:** Use supported constraint or report feature request

**E2010 - Unsupported Join**
- **Cause:** JOIN type not supported
- **Fix:** Use supported JOIN type

**E2011 - Invalid CTE**
- **Cause:** WITH clause syntax error
- **Fix:** Check CTE syntax (column list, recursion)

**E2012 - Invalid Set Operation**
- **Cause:** UNION/EXCEPT/INTERSECT syntax error
- **Fix:** Verify set operation syntax

### Semantic Errors (E3xxx)

**E3001 - Undefined Table**
- **Cause:** Table reference not found
- **Fix:** Define table or check spelling

**E3002 - Undefined Column**
- **Cause:** Column reference not found
- **Fix:** Check column exists in table

**E3003 - Type Mismatch**
- **Cause:** Expression type incompatibility
- **Fix:** Cast or convert types appropriately

**E3004 - Ambiguous Column**
- **Cause:** Column name exists in multiple tables
- **Fix:** Use table qualifier (e.g., `users.id`)

### Feature Errors (E4xxx)

**E4001 - Unsupported Feature**
- **Cause:** Feature not yet implemented
- **Fix:** Report feature request or use alternative

**E4002 - Unsupported Dialect**
- **Cause:** SQL dialect not fully supported
- **Fix:** Use standard SQL or report dialect feature request

## Performance Issues

### Slow Parsing/Tokenization

**Common Causes:**
- Very large queries, or whole dump files passed as one query
- More parallel work than there are CPUs
- Parsing the same query again and again

**Solutions:**

- Split files into statements with `gosqlx.SplitStatements` and reject oversized input.
- Use `gosqlx.ParseMultiple` or `gosqlx.ValidateMultiple` for batches.
- Cache what you derive from a query, such as its tables, by [fingerprint](FEATURE_TOUR.md#fingerprinting).

Profile before you change anything else:
```bash
go test -bench=. -cpuprofile=cpu.prof -memprofile=mem.prof
go tool pprof cpu.prof
```

The [Performance Tuning guide](PERFORMANCE_TUNING.md) covers each of these in detail.

### LSP Performance Optimization

**Issue:** The LSP server is slow with large files or frequent edits

The server parses the whole document again after each change. Split large files, and see the [LSP guide](LSP_GUIDE.md#performance) for its limits and logging.

### Linter Performance Issues

**Issue:** Linting large files or codebases is slow

**Solutions:**

The linter has no worker, cache or timeout settings. Lint fewer files and run fewer rules:
```bash
# Lint only the SQL you changed
gosqlx lint --pattern "*.sql" -r migrations/
```

In Go, build the linter from only the rules you need, and reuse one `*linter.Linter` across goroutines (it is thread-safe):
```go
l := linter.New(
    whitespace.NewTrailingWhitespaceRule(), // L001
    whitespace.NewRedundantWhitespaceRule(), // L010
)
result := l.LintDirectory("migrations", "*.sql")
```

**Benchmark and Optimize:**
```go
func BenchmarkLinterRules(b *testing.B) {
    testSQL := `
        SELECT u.id, u.name, o.total
        FROM users u
        JOIN orders o ON u.id = o.user_id
        WHERE u.active = true
    `

    // Benchmark individual rules
    rules := []linter.Rule{
        whitespace.NewTrailingWhitespaceRule(),
        whitespace.NewMixedIndentationRule(),
        whitespace.NewLongLinesRule(100),
    }
    for _, rule := range rules {
        l := linter.New(rule)
        b.Run(rule.ID(), func(b *testing.B) {
            b.ResetTimer()
            for i := 0; i < b.N; i++ {
                _ = l.LintString(testSQL, "bench.sql")
            }
        })
    }
}

// Run: go test -bench=BenchmarkLinterRules -benchmem
```

### Memory Optimization

**Issue:** High memory usage in production

The usual cause is keeping syntax trees alive in a cache, a slice or a global variable. Keep only what you need from a tree, such as its table names, and take a heap profile to find what holds the memory:
```bash
go tool pprof http://localhost:6060/debug/pprof/heap
```

With the low-level packages, release each tree in the same loop step. A `defer` inside a loop waits until the function returns:
```go
func ProcessManyQueries(queries []string) {
    for _, sql := range queries {
        processOne(sql)
    }
}

func processOne(sql string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        return
    }

    p := parser.NewParser()
    defer p.Release()

    tree, err := p.ParseFromModelTokens(tokens)
    if err != nil {
        return
    }
    defer ast.ReleaseAST(tree)

    // Use tree here.
}
```

### Pool Configuration

**Issue:** Pooled objects are not reused

The pools have no settings. Check that objects are returned:
```go
import "github.com/ajitpratap0/GoSQLX/pkg/metrics"

func LogPoolBalance() {
    for name, pool := range metrics.GetPoolStats() {
        log.Printf("%s: %d taken, %d returned", name, pool.Gets, pool.Puts)
    }
}
```

Call `metrics.Enable()` at startup first. If far fewer objects are returned than taken, look for a function that returns early without `defer`:
```go
// WRONG: the tokenizer is not returned when Tokenize fails
tkz := tokenizer.GetTokenizer()
tokens, err := tkz.Tokenize([]byte(sql))
if err != nil {
    return err
}
tokenizer.PutTokenizer(tkz)

// CORRECT
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)
```

### Large File Handling

**Issue:** Large SQL files cause timeouts or high memory use

If the CLI reports `file too large`, check the maximum in the error message and `validate.security.max_file_size` in [your configuration](CONFIGURATION.md). Split the script at statement boundaries so each file fits that limit. The ceiling is 10 MiB (10,485,760 bytes).

In Go, split the file into statements and handle them one at a time. `gosqlx.SplitStatements` understands strings, comments and procedural blocks, which splitting on `;` does not.

```go
func ProcessFile(name string) error {
    data, err := os.ReadFile(name)
    if err != nil {
        return err
    }
    for i, stmt := range gosqlx.SplitStatements(string(data), "postgresql") {
        if strings.TrimSpace(stmt) == "" {
            continue
        }
        if err := gosqlx.Validate(stmt); err != nil {
            log.Printf("statement %d: %v", i+1, err)
        }
    }
    return nil
}
```

## Memory Issues

### Common Leak Patterns

**1. Storing pooled objects:**
```go
// WRONG - Stores pooled object
type BadCache struct {
    tokenizer *tokenizer.Tokenizer
}

func (c *BadCache) Init() {
    c.tokenizer = tokenizer.GetTokenizer() // Never returned!
}

// CORRECT - Get when needed
type GoodCache struct{}

func (c *GoodCache) Process(sql string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)
    tokens, _ := tkz.Tokenize([]byte(sql))
    _ = tokens
}
```

**2. Goroutines without defer:**
```go
// WRONG - May leak on panic
func LeakyAsync(sql string) {
    go func() {
        tkz := tokenizer.GetTokenizer()
        tokens, _ := tkz.Tokenize([]byte(sql))
        tokenizer.PutTokenizer(tkz)
    }()
}

// CORRECT - Always use defer
func SafeAsync(sql string) {
    go func() {
        tkz := tokenizer.GetTokenizer()
        defer tokenizer.PutTokenizer(tkz)
        tokens, _ := tkz.Tokenize([]byte(sql))
        _ = tokens
    }()
}
```

### Memory Monitoring

Use the heap profile above rather than comparing `runtime.MemStats` by hand. Pools keep some objects after use, and the garbage collector frees them later, so a small rise in memory after the first queries is not a leak.

## Debugging Techniques

### Token Stream Analysis

```go
func AnalyzeTokenStream(sql string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        fmt.Printf("Error: %v\n", err)
        return
    }

    for i, token := range tokens {
        if token.Token.Type == models.TokenTypeEOF {
            break
        }
        fmt.Printf("%3d | Type: %3d | L%d:C%d | %q\n",
            i, token.Token.Type, token.Start.Line,
            token.Start.Column, token.Token.Value)
    }
}
```

### Parser Testing

```go
func TestParser(sql string) {
    // Tokenize
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        fmt.Printf("Tokenization error: %v\n", err)
        return
    }

    // Convert tokens
    p := parser.NewParser()
    defer p.Release()
    if err != nil {
        fmt.Printf("Token conversion error: %v\n", err)
        return
    }

    // Parse
    p := parser.NewParser()
    astTree, err := p.ParseFromModelTokens(tokens)
    if err != nil {
        fmt.Printf("Parse error: %v\n", err)
        return
    }
    defer ast.ReleaseAST(astTree)

    fmt.Printf("Parsed successfully: %d statements\n", len(astTree.Statements))
}
```

### Security Scanning

```go
import "github.com/ajitpratap0/GoSQLX/pkg/sql/security"

func CheckSQLSecurity(sql string) {
    scanner := security.NewScanner()
    result := scanner.ScanSQL(sql)

    if result.HasHighOrAbove() {
        fmt.Printf("Security issues found:\n")
        for _, finding := range result.Findings {
            fmt.Printf("- [%s] %s\n", finding.Severity, finding.Description)
        }
    }
}
```

## FAQ

### General Questions

#### Q: Why does my application panic?

**A:** Always get tokenizer from pool:
```go
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)
```

#### Q: Can I modify tokens after tokenization?

**A:** Yes. `Tokenize` returns values that you own, so you can change them before you pass them to the parser. To change a query, the [`transform` package](FEATURE_TOUR.md) is a safer choice, because it edits the syntax tree.

#### Q: How do I handle large SQL files (>10MB)?

**A:** Split the script into files that fit the CLI limit before running the command. In Go, use `gosqlx.SplitStatements` to process one statement at a time. See [Large File Handling](#large-file-handling).

#### Q: How do I test for race conditions?

**A:** Use Go's race detector:
```bash
go test -race ./...
go run -race main.go
```

#### Q: Can I use GoSQLX with database/sql?

**A:** Yes, use it to validate queries before execution:
```go
func ValidateBeforeExecute(db *sql.DB, query string) error {
    if err := gosqlx.Validate(query); err != nil {
        return fmt.Errorf("invalid SQL: %w", err)
    }

    _, err := db.Exec(query)
    return err
}
```

### LSP Questions

#### Q: How do I configure my IDE to use the GoSQLX LSP server?

**A:** Add to your IDE configuration:

**VS Code** - Install the [GoSQLX extension](https://marketplace.visualstudio.com/items?itemName=ajitpratap0.gosqlx). It includes the server.

**Neovim** - Add to `init.lua`:
```lua
require('lspconfig').gosqlx.setup{
  cmd = {'gosqlx', 'lsp'},
  filetypes = {'sql'},
}
```

#### Q: Why aren't diagnostics showing in my IDE?

**A:** Check these common issues:
1. Ensure file is saved
2. Check that the file is a `.sql` file the editor associates with the SQL language
3. Verify `gosqlx` is in PATH: `which gosqlx`
4. Check LSP server logs: `gosqlx lsp --log /tmp/lsp.log`

#### Q: Can I disable specific linter rules in the LSP?

**A:** Set `gosqlx.lintProfile` to `off` for syntax diagnostics only, `core` for ten rules or `full` for all 30. The `rules` map in the `.gosqlx.yml` of the workspace folder then enables or disables single rules. Changes to the file apply to open documents at once in VS Code.
```yaml
rules:
  L001:
    enabled: false  # Disable trailing whitespace
  L002:
    enabled: true
```

#### Q: How do I get hover documentation to work?

**A:** It is always on in the server and covers SQL keywords. See [Hover Information Not Displaying](#issue-hover-information-not-displaying).

### Linter Questions

#### Q: Which linter rules support auto-fix?

**A:** Nine rules, as listed in the [Linting Rules reference](LINTING_RULES.md):
- **L001**: Trailing Whitespace
- **L002**: Mixed Indentation
- **L003**: Consecutive Blank Lines
- **L006**: Column Alignment
- **L007**: Keyword Case Consistency
- **L008**: Comma Placement
- **L009**: Aliasing Consistency, only to insert `AS` when the `as: explicit` setting asks for it
- **L010**: Redundant Whitespace
- **L021**: OR Instead of IN, for whole numbers and strings (`--profile full`)

The other rules only report, because their findings have more than one possible correction or need knowledge of the data.

#### Q: How do I run only specific linter rules?

**A:** Choose the `core` or `full` profile, then add or remove rules in `.gosqlx.yml`. In Go, you can also pass the rules to `linter.New(rules...)`.
```go
l := linter.New(
    whitespace.NewTrailingWhitespaceRule(),
    whitespace.NewMixedIndentationRule(),
)
```

In `.gosqlx.yml`:
```yaml
rules:
  L004:
    enabled: false
  L005:
    enabled: false
```

#### Q: Can I customize linter rule severity?

**A:** Yes, in `.gosqlx.yml`:
```yaml
rules:
  L001:
    severity: error    # error, warning, info
  L002:
    severity: warning
```

#### Q: How do I ignore linter warnings for specific queries?

**A:** Add a comment to the line, or on its own line above it:
```sql
SELECT * FROM events; -- gosqlx:ignore L016
```

`-- gosqlx:ignore-file L016` covers the whole file. See [Ignore Comments](LINTING_RULES.md#ignore-comments). To skip files, use the `ignore` list in `.gosqlx.yml`.

### Parser Questions

#### Q: Does GoSQLX support PostgreSQL JSON operators?

**A:** Yes, all PostgreSQL JSON operators are supported:
```sql
-- Extraction: ->, ->>
SELECT data->>'name' FROM users;

-- Path: #>, #>>
SELECT data#>'{address,city}' FROM users;

-- Containment: @>, <@
SELECT * FROM products WHERE attrs @> '{"color":"red"}';

-- Existence: ?, ?|, ?&
SELECT * FROM users WHERE profile ? 'email';
```

#### Q: Can I parse LATERAL JOINs?

**A:** Yes, LATERAL JOIN is supported:
```sql
SELECT u.name, r.order_date
FROM users u,
LATERAL (SELECT * FROM orders WHERE user_id = u.id LIMIT 3) r;
```

#### Q: Are DISTINCT ON queries supported?

**A:** Yes, PostgreSQL DISTINCT ON is fully supported:
```sql
SELECT DISTINCT ON (dept_id) dept_id, name, salary
FROM employees
ORDER BY dept_id, salary DESC;
```

#### Q: Can I use FILTER clauses in aggregates?

**A:** Yes, FILTER clauses are supported:
```sql
SELECT
  COUNT(*) FILTER (WHERE status = 'active') AS active,
  SUM(amount) FILTER (WHERE type = 'credit') AS credits
FROM transactions;
```

#### Q: Does the parser support RETURNING clauses?

**A:** Yes, RETURNING works with INSERT/UPDATE/DELETE:
```sql
INSERT INTO users (name, email)
VALUES ('John', 'john@example.com')
RETURNING id, created_at;
```

### Security Questions

#### Q: How do I scan SQL for injection vulnerabilities?

**A:** Use the security scanner API (there is no `gosqlx security` subcommand):
```go
import "github.com/ajitpratap0/GoSQLX/pkg/sql/security"

scanner := security.NewScanner()
result := scanner.ScanSQL(sqlQuery)

if result.HasHighOrAbove() {
    // Handle security issues
}
```

#### Q: Why is my UNION query flagged as SQL injection?

**A:** The scanner cannot tell a UNION that you wrote from an injected one. See [False Positives on UNION Queries](#issue-false-positives-on-union-queries).

#### Q: Can I customize security scan severity levels?

**A:** Yes, in Go code. This scanner reports only findings of high severity and above:
```go
scanner, err := security.NewScannerWithSeverity(security.SeverityHigh)
```

### Configuration Questions

#### Q: Where should I place the `.gosqlx.yml` file?

**A:** The CLI uses the first file it finds:
1. `.gosqlx.yml` in the current directory
2. `~/.gosqlx.yml`
3. `/etc/gosqlx.yml`

See [Configuration](CONFIGURATION.md) for every option.

#### Q: How do I generate a default configuration file?

**A:** Use the init command:
```bash
gosqlx config init
# Creates .gosqlx.yml with default settings
```

#### Q: Can I use different configs for different environments?

**A:** Yes. Set `GOSQLX_CONFIG` to the path of the file to use. In Go, pass the path to `config.Load` from `pkg/linter/config`.

```go
cfg, err := config.Load("ci/.gosqlx.yml") // pick the file per environment
```

### Performance Questions

#### Q: Why is the LSP server slow with large files?

**A:** It parses the whole document again after each change. See [LSP Performance Optimization](#lsp-performance-optimization).

#### Q: How can I improve linter performance?

**A:** Run only the rules you need and reuse one `*linter.Linter` (it is thread-safe) across goroutines. See [Linter Performance Issues](#linter-performance-issues).

#### Q: What's the expected performance for parsing?

**A:** See the [benchmarks page](https://gosqlx.dev/benchmarks/) for measured numbers, each labelled with stage (tokenize / parse / end-to-end), hardware and Go version. Reproduce them locally with `task bench`.

### Contributing

#### Q: How do I contribute bug fixes?

**A:** Submit an issue with:
- Go version and GoSQLX version (`gosqlx --version`)
- Minimal reproduction case with SQL
- Full error message
- Sample code

#### Q: How do I request a new feature?

**A:** Create a GitHub issue with:
- Feature description
- Use case and motivation
- Example SQL queries
- Expected behavior

#### Q: Can I contribute new linter rules?

**A:** Yes! Follow these steps:
1. Review `docs/LINTING_RULES.md` for rule structure
2. Implement rule in `pkg/linter/rules/`
3. Add tests in `pkg/linter/rules/*_test.go`
4. Update documentation
5. Submit pull request

## Getting Help

### Documentation Resources

1. **Quick Start**: `docs/GETTING_STARTED.md` - Basic usage and setup
2. **Comprehensive Guide**: `docs/USAGE_GUIDE.md` - Detailed SDK documentation
3. **LSP Guide**: `docs/LSP_GUIDE.md` - LSP server setup and IDE integration
4. **Linting Rules**: `docs/LINTING_RULES.md` - All 30 linter rules reference
5. **Configuration**: `docs/CONFIGURATION.md` - .gosqlx.yml file structure
6. **SQL Compatibility**: `docs/SQL_COMPATIBILITY.md` - Dialect support matrix

### Code Examples

1. **Test Suite**: Check `*_test.go` files for usage examples
2. **Benchmarks**: Review `*_bench_test.go` for performance patterns
3. **Examples**: See `examples/` directory for real-world usage
4. **Tutorials**: See `examples/tutorials/` for step-by-step guides

### Debugging Tools

```bash
# LSP debug logging
gosqlx lsp --log /tmp/gosqlx-lsp.log

# View tokenization
gosqlx parse --tokens query.sql

# Check AST structure
gosqlx parse --format json query.sql | jq .

# Profile performance
go test -bench=. -cpuprofile=cpu.prof
go tool pprof cpu.prof
```

### Common Issue Checklist

Before submitting an issue, verify:

- [ ] Using latest version: `gosqlx --version`
- [ ] Configuration valid: `gosqlx config validate`
- [ ] Pool usage correct: Always use `defer` with `PutTokenizer()` and `ReleaseAST()`
- [ ] Race detector clean: `go test -race ./...`
- [ ] Minimal reproduction case prepared
- [ ] Error messages captured completely
- [ ] Environment details documented (OS, Go version)

### Specific Troubleshooting

**LSP Issues:**
1. Check server is running: `ps aux | grep gosqlx`
2. Verify PATH: `which gosqlx`
3. Test manually: `echo "SELECT * FROM users" | gosqlx validate`
4. Check logs: `tail -f /tmp/gosqlx-lsp.log`

**Linter Issues:**
1. See the available rules: [Linting Rules](LINTING_RULES.md)
2. Run the linter on a single file: `gosqlx lint query.sql`
3. Verbose output: `gosqlx lint --verbose query.sql`

**Parser Issues:**
1. Test tokenization: `gosqlx parse --tokens query.sql`
2. Check AST: `gosqlx parse --format json query.sql`
3. Validate syntax: `gosqlx validate query.sql`

### Submitting Issues

When submitting bug reports, include:

````markdown
### Environment
- GoSQLX version: `gosqlx --version`
- Go version: `go version`
- OS: `uname -a`

### Issue Description
[Clear description of the problem]

### Reproduction
```sql
-- Minimal SQL that reproduces the issue
SELECT * FROM users WHERE id = 1;
```

### Expected Behavior
[What you expected to happen]

### Actual Behavior
[What actually happened, with full error messages]

### Additional Context
- Configuration file (if relevant)
- IDE/editor being used (for LSP issues)
- Relevant code snippets
````

### Performance Issues

If experiencing performance problems:

1. **Collect Metrics:**
```go
import "github.com/ajitpratap0/GoSQLX/pkg/metrics"

metrics.Enable() // once, at startup

stats := metrics.GetStats()
log.Printf("%d queries, average %v", stats.TokenizeOperations, stats.AverageTokenizeDuration)
```

2. **Profile Application:**
```bash
go test -bench=. -cpuprofile=cpu.prof -memprofile=mem.prof
go tool pprof -http=:8080 cpu.prof
```

3. **Check Pool Usage:**
```bash
# Look for missing defer statements
grep -n "GetTokenizer()" *.go | grep -v "defer"
```

### Community Support

- **GitHub Issues**: https://github.com/ajitpratap0/GoSQLX/issues
- **Discussions**: Use GitHub Discussions for questions
- **Examples**: Check closed issues for similar problems
- **Contributing**: See CONTRIBUTING.md for guidelines

### Quick Reference

**Most Common Issues:**
1. Missing `defer` with pool operations
2. `gosqlx` not in PATH for editor integration
3. Configuration file syntax errors (YAML validation)
4. Race conditions from shared tokenizer instances
5. Memory leaks from unreleased AST objects

**Quick Fixes:**
```go
// ALWAYS do this:
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)  // MANDATORY

astObj := ast.NewAST()
defer ast.ReleaseAST(astObj)  // MANDATORY

// NEVER share across goroutines:
// Each goroutine needs its own tokenizer instance
```

**Remember:**
- Most issues stem from improper pool usage or missing `defer` statements
- LSP issues are usually PATH or configuration problems
- Parser issues often need SQL dialect clarification
- Performance issues typically relate to pool usage or file size

---

**Still Stuck?** Check existing issues or create a new one with full details.
