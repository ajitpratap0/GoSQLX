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

**Symptom:** `gosqlx lsp` command exits immediately or hangs

**Common Causes:**
1. Port already in use
2. Invalid configuration
3. Permission issues with log file

**Diagnosis:**
```bash
# Check if port is in use
lsof -i :9999  # Default LSP port

# Start with debug logging
gosqlx lsp --log /tmp/gosqlx-lsp.log

# Check log file for errors
tail -f /tmp/gosqlx-lsp.log
```

**Solutions:**
```bash
# Solution 1: Use different port (if implementing custom transport)
# For stdio (default), no port conflict possible

# Solution 2: Check configuration file
cat .gosqlx.yml
# Ensure valid YAML syntax

# Solution 3: Test with minimal config
rm .gosqlx.yml
gosqlx lsp  # Uses defaults
```

**Code Example - Programmatic LSP Server:**
```go
import (
    "context"
    "github.com/ajitpratap0/GoSQLX/pkg/lsp"
    "log"
)

func StartLSPServer() {
    server := lsp.NewServer()

    // Set up error handler
    server.OnError(func(err error) {
        log.Printf("LSP error: %v", err)
    })

    // Start server
    if err := server.Start(context.Background()); err != nil {
        log.Fatalf("Failed to start LSP: %v", err)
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
```json
{
  "gosqlx.lsp.enabled": true,
  "gosqlx.lsp.command": "gosqlx",
  "gosqlx.lsp.args": ["lsp"],
  "gosqlx.lsp.trace.server": "verbose"
}
```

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

# 4. Enable verbose logging
export GOSQLX_LSP_VERBOSE=1
gosqlx lsp
```

#### Issue: Diagnostics Not Appearing

**Symptom:** Errors in SQL but no diagnostics shown in IDE

**Common Causes:**
1. File not saved
2. Diagnostics disabled in config
3. Severity threshold too high
4. File type not recognized as SQL

**Solutions:**
```yaml
# .gosqlx.yml - Enable all diagnostics
lsp:
  diagnostics:
    enabled: true
    severity_threshold: "hint"  # Show all levels
    debounce_ms: 300
    max_diagnostics: 100
```

**Verify Diagnostics Programmatically:**

The LSP server publishes parse errors, so reproduce them with the same recovering parser (this is not the linter):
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

**Symptom:** LSP server consumes excessive memory with large SQL files

**Common Causes:**
1. Full file re-parsing on every change
2. AST cache growing unbounded
3. Too many diagnostics stored

**Solutions:**
```yaml
# .gosqlx.yml - Optimize for large files
lsp:
  max_file_size: 1048576  # 1MB limit
  diagnostics:
    max_diagnostics: 50  # Limit diagnostic count
    debounce_ms: 1000    # Reduce parsing frequency
```

The parser's own limits (`parser.MaxRecursionDepth`, `tokenizer.MaxTokens`) are
fixed constants, not settings; see "Complex Nested Query Parsing" below.

**Monitor Memory Usage:**
```go
import (
    "runtime"
    "time"
)

func MonitorLSPMemory() {
    ticker := time.NewTicker(10 * time.Second)
    defer ticker.Stop()

    for range ticker.C {
        var m runtime.MemStats
        runtime.ReadMemStats(&m)
        log.Printf("LSP Memory: Alloc=%dMB HeapInuse=%dMB",
            m.Alloc/1024/1024, m.HeapInuse/1024/1024)

        // Force GC if memory high
        if m.Alloc > 500*1024*1024 { // 500MB
            runtime.GC()
        }
    }
}
```

#### Issue: Hover Information Not Displaying

**Symptom:** No information shown when hovering over SQL keywords or identifiers

**Common Cause:** Hover provider not fully implemented or position calculation incorrect

**Workaround:**
```yaml
# .gosqlx.yml - Enable hover with fallback
lsp:
  hover:
    enabled: true
    show_documentation: true
    show_examples: true
```

**Test Hover Programmatically:**
```go
func TestHover(content string, line, char int) {
    server := lsp.NewServer()

    // Simulate hover request
    params := lsp.HoverParams{
        TextDocument: lsp.TextDocumentIdentifier{URI: "file:///test.sql"},
        Position:     lsp.Position{Line: line, Character: char},
    }

    hover, err := server.Hover(params)
    if err != nil {
        log.Printf("Hover failed: %v", err)
        return
    }

    log.Printf("Hover content: %s", hover.Contents)
}
```

### Linter Issues

#### Issue: Auto-Fix Not Working

**Symptom:** Running `gosqlx lint --auto-fix` doesn't modify files

**Common Causes:**
1. Rule doesn't support auto-fix
2. File permissions prevent writing
3. Syntax errors prevent parsing

**Diagnosis:**

The CLI auto-fixes only the style rules that support it: L001 (Trailing Whitespace), L002 (Mixed Indentation), L003 (Consecutive Blank Lines), L007 (Keyword Case Consistency) and L010 (Redundant Whitespace). See the [Linting Rules reference](LINTING_RULES.md) for the full list of rules and which ones are auto-fixable. Violations from other rules, for example L004 (Indentation Depth) and L005 (Long Lines), are reported but never rewritten.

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
# Run the CLI on the file; it reports every violation from the style rules L001-L010
gosqlx lint query.sql
```

The CLI runs only the style rules L001-L010 (see [Linting Rules](LINTING_RULES.md)). The safety, performance and naming rules (L011-L030) run only through the Go library, so a missing L011-L030 violation on the command line is expected.

**Solutions:**
```yaml
# .gosqlx.yml - read by pkg/linter/config (Go library), not by the gosqlx lint CLI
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

Rule IDs are `L001` to `L030`; severities are `error`, `warning` and `info`. Unknown rule IDs become `Config.Warnings` rather than errors, but an unknown top-level key (for example a `linter:` wrapper) is a load error.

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

`gosqlx lint` loads `.gosqlx.yml` like the other commands (a broken file is an error, and `validate.dialect` is the default dialect), then runs the style rules L001-L010 with its own flags (`--max-length`, `--auto-fix`, `--fail-on-warn`, `--dialect`, `--security`). Rule-level settings under `linter:` are read by the Go package `pkg/linter/config`, not by the CLI.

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

**Symptom:** Legitimate UNION queries flagged as SQL injection risks

**Common Cause:** Security scanner detects UNION keyword without context

**Solutions:**
```go
import "github.com/ajitpratap0/GoSQLX/pkg/sql/security"

// Solution 1: Use parameterized queries (recommended)
func SafeUnionQuery(userID int) string {
    return fmt.Sprintf(`
        SELECT name, email FROM users WHERE id = %d
        UNION
        SELECT name, email FROM archived_users WHERE id = %d
    `, userID, userID)
}

// Solution 2: Suppress false positives
func ScanWithContext(sql string) {
    scanner := security.NewScanner()
    result := scanner.Scan(sql)

    // Filter findings by context
    realThreats := []security.Finding{}
    for _, finding := range result.Findings {
        if !isFalsePositive(finding, sql) {
            realThreats = append(realThreats, finding)
        }
    }
}

func isFalsePositive(finding security.Finding, sql string) bool {
    // Check if UNION is part of legitimate query structure
    if finding.Pattern == "UNION" {
        // Verify UNION has proper SELECT statements
        if strings.Contains(sql, "SELECT") &&
           strings.Count(sql, "SELECT") >= 2 {
            return true
        }
    }
    return false
}
```

**Configuration:**
```yaml
# .gosqlx.yml - Tune security scanner
security:
  enabled: true
  severity_threshold: "medium"  # Ignore low-severity findings

  # Disable specific patterns if false positives
  ignore_patterns:
    - "UNION in subquery"

  # Enable allowlist for known-safe patterns
  allowlist:
    - "SELECT .* UNION SELECT .* FROM"
```

#### Issue: Pattern Detection Missing Obfuscated Injections

**Symptom:** Security scanner doesn't detect sophisticated injection attempts

**Common Cause:** Scanner uses simple pattern matching, not semantic analysis

**Solutions:**
```go
// Enhanced security checking
func EnhancedSecurityScan(sql string) error {
    // Step 1: Basic pattern scanning
    scanner := security.NewScanner()
    result := scanner.Scan(sql)

    if result.HasHighOrAbove() {
        return fmt.Errorf("high-risk SQL detected")
    }

    // Step 2: Parse and validate structure
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        return fmt.Errorf("failed to tokenize: %v", err)
    }

    // Step 3: Check for suspicious patterns
    if hasSuspiciousComments(tokens) {
        return fmt.Errorf("suspicious comment detected")
    }

    if hasNestedQuotes(tokens) {
        return fmt.Errorf("nested quotes detected")
    }

    return nil
}

func hasSuspiciousComments(tokens []models.TokenWithSpan) bool {
    for _, t := range tokens {
        if t.Token.Type == models.TokenTypeComment {
            // Check for comment injection patterns
            if strings.Contains(t.Token.Value, "';") ||
               strings.Contains(t.Token.Value, "';--") {
                return true
            }
        }
    }
    return false
}
```

#### Issue: Performance Impact on Large Codebases

**Symptom:** Security scanning slows down CI/CD pipeline

**Solutions:**
```yaml
# .gosqlx.yml - Optimize security scanning
security:
  enabled: true
  max_file_size: 524288  # 512KB limit
  timeout_ms: 5000       # 5 second timeout per file
  parallel: true         # Scan files in parallel
  cache_results: true    # Cache scan results
```

**Selective Scanning:**
```go
func SelectiveScan(files []string) error {
    scanner := security.NewScanner()

    // Scan only user-input handling files
    for _, file := range files {
        if !strings.Contains(file, "_handler") &&
           !strings.Contains(file, "_controller") {
            continue  // Skip non-critical files
        }

        content, _ := os.ReadFile(file)
        result := scanner.Scan(string(content))

        if result.HasHighOrAbove() {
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

`gosqlx validate` does this for you: when a file fails as a whole it re-checks
it statement by statement, so a file past the token limit validates as long as
each statement is under it.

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
- Very large SQL queries (>1MB)
- Not reusing tokenizers from pool
- Processing in tight loops
- LSP server re-parsing entire files on every keystroke

**Solutions:**

```go
// 1. Reuse tokenizers for batch processing
func BatchProcess(queries []string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    for _, sql := range queries {
        tkz.Reset()
        tokens, _ := tkz.Tokenize([]byte(sql))
        // Process...
    }
}

// 2. Parallel processing with worker pool
func ParallelProcess(queries []string) {
    numWorkers := runtime.NumCPU()
    work := make(chan string, len(queries))

    for _, sql := range queries {
        work <- sql
    }
    close(work)

    var wg sync.WaitGroup
    for i := 0; i < numWorkers; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            tkz := tokenizer.GetTokenizer()
            defer tokenizer.PutTokenizer(tkz)

            for sql := range work {
                tkz.Reset()
                tokens, _ := tkz.Tokenize([]byte(sql))
                // Process...
            }
        }()
    }
    wg.Wait()
}

// 3. Limit input size
const MaxQuerySize = 1_000_000 // 1MB
if len(sql) > MaxQuerySize {
    return fmt.Errorf("query too large: %d bytes", len(sql))
}
```

**Profiling:**
```bash
# CPU profiling
go test -bench=. -cpuprofile=cpu.prof
go tool pprof cpu.prof

# Memory profiling
go test -bench=. -memprofile=mem.prof
go tool pprof mem.prof

# Live profiling
import _ "net/http/pprof"
# Visit http://localhost:6060/debug/pprof/
```

### LSP Performance Optimization

**Issue:** LSP server slow with large files or frequent edits

**Solutions:**
```yaml
# .gosqlx.yml - Performance tuning
lsp:
  # Debounce diagnostics to reduce parsing frequency
  diagnostics:
    debounce_ms: 500  # Wait 500ms after last edit before re-parsing
    max_diagnostics: 50

  # Limit file size
  max_file_size: 1048576  # 1MB limit

  # Enable incremental parsing (if supported)
  incremental_sync: true

parser:
  # Enable parser caching
  cache_enabled: true
  cache_ttl_seconds: 300  # 5 minutes
```

**Code-Level Optimization:**
```go
import (
    "sync"
    "time"
)

// Debouncer prevents excessive re-parsing
type Debouncer struct {
    mu    sync.Mutex
    timer *time.Timer
    delay time.Duration
}

func NewDebouncer(delay time.Duration) *Debouncer {
    return &Debouncer{delay: delay}
}

func (d *Debouncer) Debounce(fn func()) {
    d.mu.Lock()
    defer d.mu.Unlock()

    if d.timer != nil {
        d.timer.Stop()
    }

    d.timer = time.AfterFunc(d.delay, fn)
}

// Usage in LSP server
type LSPServer struct {
    debouncer *Debouncer
}

func (s *LSPServer) OnDocumentChange(content string) {
    // Debounce diagnostics
    s.debouncer.Debounce(func() {
        s.runDiagnostics(content)
    })
}
```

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

**Diagnosis:**
```go
import (
    "runtime"
    "runtime/debug"
    "time"
)

func MonitorMemoryUsage() {
    ticker := time.NewTicker(30 * time.Second)
    defer ticker.Stop()

    for range ticker.C {
        var m runtime.MemStats
        runtime.ReadMemStats(&m)

        log.Printf("Memory Stats:")
        log.Printf("  Alloc: %d MB", m.Alloc/1024/1024)
        log.Printf("  TotalAlloc: %d MB", m.TotalAlloc/1024/1024)
        log.Printf("  Sys: %d MB", m.Sys/1024/1024)
        log.Printf("  NumGC: %d", m.NumGC)
        log.Printf("  HeapObjects: %d", m.HeapObjects)

        // Alert if memory high
        if m.Alloc > 500*1024*1024 { // 500MB
            log.Println("WARNING: High memory usage detected")
            debug.FreeOSMemory()
        }
    }
}
```

**Solutions:**
```yaml
# .gosqlx.yml - Memory optimization
parser:
  pool_size: 100  # Limit pool size
  max_ast_cache: 50  # Limit AST cache

lsp:
  max_documents: 100  # Limit open documents
  gc_interval_seconds: 300  # Run GC every 5 minutes
```

**Code-Level Optimization:**
```go
// Proper resource cleanup
func ProcessManyQueries(queries []string) {
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    p := parser.NewParser()

    for i, sql := range queries {
        // Reset tokenizer between uses
        tkz.Reset()

        tokens, err := tkz.Tokenize([]byte(sql))
        if err != nil {
            continue
        }

        p := parser.NewParser()
        defer p.Release()
        astTree, err := p.ParseFromModelTokens(tokens)
        if err != nil {
            continue
        }

        // CRITICAL: Always release AST
        ast.ReleaseAST(astTree)

        // Periodic GC for long-running processes
        if i%1000 == 0 {
            runtime.GC()
        }
    }
}
```

### Pool Configuration

**Issue:** Pool not providing expected performance benefits

**Diagnosis:**
```go
import "github.com/ajitpratap0/GoSQLX/pkg/metrics"

func DiagnosePoolPerformance() {
    snapshot := metrics.GetSnapshot()

    log.Printf("Pool Statistics:")
    log.Printf("  Tokenizer Gets: %d", snapshot.TokenizerGets)
    log.Printf("  Tokenizer Puts: %d", snapshot.TokenizerPuts)
    log.Printf("  AST Gets: %d", snapshot.ASTGets)
    log.Printf("  AST Puts: %d", snapshot.ASTPuts)

    // Calculate hit rates
    getTotal := snapshot.TokenizerGets
    putTotal := snapshot.TokenizerPuts
    hitRate := float64(putTotal) / float64(getTotal) * 100

    log.Printf("  Pool Hit Rate: %.2f%%", hitRate)

    // Should be >95% in production
    if hitRate < 95.0 {
        log.Println("WARNING: Low pool hit rate - check for resource leaks")
    }
}
```

**Solutions:**
```go
// Ensure proper pool usage pattern
func CorrectPoolUsage() {
    // ALWAYS use defer immediately after Get
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)  // MANDATORY

    // Use the object
    tokens, _ := tkz.Tokenize([]byte("SELECT * FROM users"))

    // AST pool usage
    astObj := ast.NewAST()
    defer ast.ReleaseAST(astObj)  // MANDATORY

    // Object automatically returned to pool on function exit
}

// Common mistake - conditional return
func IncorrectPoolUsage(sql string) error {
    tkz := tokenizer.GetTokenizer()

    tokens, err := tkz.Tokenize([]byte(sql))
    if err != nil {
        return err  // LEAK! Tokenizer never returned
    }

    tokenizer.PutTokenizer(tkz)
    return nil
}
```

### Large File Handling

**Issue:** Processing large SQL files (>10MB) causes timeouts or memory issues

**Solutions:**
```go
import (
    "bufio"
    "io"
    "os"
)

// Stream large files instead of loading into memory
func ProcessLargeFile(filename string) error {
    file, err := os.Open(filename)
    if err != nil {
        return err
    }
    defer file.Close()

    reader := bufio.NewReader(file)
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    var buffer []byte
    delimiter := []byte(";")

    for {
        line, err := reader.ReadBytes('\n')
        if err != nil && err != io.EOF {
            return err
        }

        buffer = append(buffer, line...)

        // Process when we hit a delimiter
        if bytes.Contains(buffer, delimiter) {
            statements := bytes.Split(buffer, delimiter)

            for i := 0; i < len(statements)-1; i++ {
                stmt := statements[i]
                if len(bytes.TrimSpace(stmt)) == 0 {
                    continue
                }

                tkz.Reset()
                tokens, _ := tkz.Tokenize(stmt)
                // Process tokens...
            }

            // Keep incomplete statement in buffer
            buffer = statements[len(statements)-1]
        }

        if err == io.EOF {
            break
        }
    }

    return nil
}

// Alternative: Memory-mapped files for very large files
func ProcessMemoryMappedFile(filename string) error {
    // Use mmap for efficient large file access
    // Implementation depends on platform
    return nil
}
```

**Configuration:**
```yaml
# .gosqlx.yml - Large file handling
parser:
  streaming_mode: true
  chunk_size: 65536  # 64KB chunks

lsp:
  max_file_size: 10485760  # 10MB limit
  stream_large_files: true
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

```go
func MonitorMemory() {
    var m runtime.MemStats
    runtime.ReadMemStats(&m)
    fmt.Printf("Alloc: %d MB, NumGC: %d\n", m.Alloc/1024/1024, m.NumGC)
}

func DetectLeak() {
    var m runtime.MemStats
    runtime.GC()
    runtime.ReadMemStats(&m)
    baseline := m.Alloc

    for i := 0; i < 1000; i++ {
        tkz := tokenizer.GetTokenizer()
        tkz.Tokenize([]byte("SELECT * FROM users"))
        tokenizer.PutTokenizer(tkz)
    }

    runtime.GC()
    runtime.ReadMemStats(&m)
    leaked := m.Alloc - baseline
    fmt.Printf("Potential leak: %d bytes\n", leaked)
}
```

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
    result := scanner.Scan(sql)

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

**A:** Yes, tokens are copies and can be safely modified:
```go
tokens, _ := tkz.Tokenize([]byte(sql))
for i := range tokens {
    if tokens[i].Token.Type == models.TokenTypeIdentifier {
        tokens[i].Token.Value = strings.ToUpper(tokens[i].Token.Value)
    }
}
```

#### Q: How do I handle large SQL files (>10MB)?

**A:** Stream and process in chunks:
```go
func ProcessLargeFile(filename string) error {
    file, _ := os.Open(filename)
    defer file.Close()

    scanner := bufio.NewScanner(file)
    scanner.Split(SplitOnSemicolon) // Custom splitter

    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    for scanner.Scan() {
        tkz.Reset()
        tokens, _ := tkz.Tokenize([]byte(scanner.Text()))
        // Process tokens...
    }
    return scanner.Err()
}
```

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
    tkz := tokenizer.GetTokenizer()
    defer tokenizer.PutTokenizer(tkz)

    if _, err := tkz.Tokenize([]byte(query)); err != nil {
        return fmt.Errorf("invalid SQL: %v", err)
    }

    _, err := db.Exec(query)
    return err
}
```

### LSP Questions

#### Q: How do I configure my IDE to use the GoSQLX LSP server?

**A:** Add to your IDE configuration:

**VS Code** - Create `.vscode/settings.json`:
```json
{
  "gosqlx.lsp.enabled": true,
  "gosqlx.lsp.command": "gosqlx",
  "gosqlx.lsp.args": ["lsp"]
}
```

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

**A:** The LSP server does not run lint rules; it reports parse/syntax errors only. To lint, use `gosqlx lint` (L001-L010) or `gosqlx.Lint` / `pkg/linter` (all 30 rules), and disable rules with the `rules` map read by `pkg/linter/config`:
```yaml
rules:
  L001:
    enabled: false  # Disable trailing whitespace
  L002:
    enabled: true
```

#### Q: How do I get hover documentation to work?

**A:** Hover support is IDE-dependent. Ensure:
1. LSP server is running: `ps aux | grep gosqlx`
2. Hover is enabled in `.gosqlx.yml`:
```yaml
lsp:
  hover:
    enabled: true
    show_documentation: true
```

### Linter Questions

#### Q: Which linter rules support auto-fix?

**A:** Five rules, as listed in the [Linting Rules reference](LINTING_RULES.md):
- **L001**: Trailing Whitespace
- **L002**: Mixed Indentation
- **L003**: Consecutive Blank Lines
- **L007**: Keyword Case Consistency
- **L010**: Redundant Whitespace

Not auto-fixable: L004 (Indentation Depth), L005 (Long Lines), L006 (Column Alignment), L008 (Comma Placement), L009 (Aliasing Consistency) and the safety, performance and naming rules L011-L030.

#### Q: How do I run only specific linter rules?

**A:** The CLI cannot select rules; `gosqlx lint` always runs the style rules L001-L010. To run a subset, use `.gosqlx.yml` with `pkg/linter/config`, or pass just the rules you want to `linter.New(rules...)`:
```go
l := linter.New(
    whitespace.NewTrailingWhitespaceRule(),
    whitespace.NewMixedIndentationRule(),
)
```

Or disable rules in `.gosqlx.yml`:
```yaml
rules:
  L004:
    enabled: false
  L005:
    enabled: false
```

#### Q: Can I customize linter rule severity?

**A:** Yes, in `.gosqlx.yml` (read by `pkg/linter/config`):
```yaml
rules:
  L001:
    severity: error    # error, warning, info
  L002:
    severity: warning
```

#### Q: How do I ignore linter warnings for specific queries?

**A:** Use inline comments (feature planned):
```sql
-- gosqlx-disable-next-line L007
SELECT * FROM users;

-- gosqlx-disable L001
select * from orders;
-- gosqlx-enable L001
```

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
result := scanner.Scan(sqlQuery)

if result.HasHighOrAbove() {
    // Handle security issues
}
```

#### Q: Why is my UNION query flagged as SQL injection?

**A:** Security scanner may flag UNION queries. Verify:
1. Query is properly parameterized
2. UNION is structurally valid
3. Consider whitelisting in `.gosqlx.yml`:
```yaml
security:
  allowlist:
    - "SELECT .* UNION SELECT .* FROM"
```

#### Q: Can I customize security scan severity levels?

**A:** Yes, configure thresholds:
```yaml
security:
  enabled: true
  severity_threshold: "medium"  # Only report medium+ findings
```

### Configuration Questions

#### Q: Where should I place the `.gosqlx.yml` file?

**A:** Configuration file search order:
1. `.gosqlx.yml` in current directory
2. `.gosqlx.yml` in parent directories (up to git root)
3. `~/.gosqlx.yml` (user home directory)

#### Q: How do I generate a default configuration file?

**A:** Use the init command:
```bash
gosqlx config init
# Creates .gosqlx.yml with default settings
```

> **Note:** The CLI config written by `gosqlx config init` (top-level `format`, `validate`, `output`, `analyze` keys) and the `pkg/linter/config` schema (`rules`, `ignore`) cannot share one `.gosqlx.yml`, because the linter config rejects unknown keys. Keep the linter config in a separate file and pass its path explicitly to `config.Load`.

#### Q: Can I use different configs for different environments?

**A:** Yes. `gosqlx lint` does not read `.gosqlx.yml`, so choose the file in Go code with `config.Load`:
```go
cfg, err := config.Load("ci/.gosqlx.yml") // pick the file per environment
```

### Performance Questions

#### Q: Why is the LSP server slow with large files?

**A:** Optimize configuration:
```yaml
lsp:
  max_file_size: 1048576  # 1MB limit
  diagnostics:
    debounce_ms: 500      # Reduce parsing frequency
    max_diagnostics: 50
```

#### Q: How can I improve linter performance?

**A:** Run only the rules you need and reuse one `*linter.Linter` (it is thread-safe) across goroutines. See [Linter Performance Issues](#linter-performance-issues).

#### Q: What's the expected performance for parsing?

**A:** See the [benchmarks page](/benchmarks/) for measured numbers, each labelled with stage (tokenize / parse / end-to-end), hardware and Go version. Reproduce them locally with `task bench`.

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
# Enable verbose logging
export GOSQLX_DEBUG=1
gosqlx parse query.sql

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

snapshot := metrics.GetSnapshot()
log.Printf("Pool hit rate: %.2f%%",
    float64(snapshot.TokenizerPuts)/float64(snapshot.TokenizerGets)*100)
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
1. Missing `defer` with pool operations (95% of panics)
2. LSP not in PATH (most IDE integration issues)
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