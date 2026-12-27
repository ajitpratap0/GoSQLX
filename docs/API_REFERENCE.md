# GoSQLX API Reference

GoSQLX is split into small packages with a one-way dependency chain. Most programs only need the high-level `gosqlx` package; the lower-level packages are there when you need control over pooling, tokens or individual AST nodes.

Each package has its own reference page. Signatures on [pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX) are generated from the source and are authoritative when the two disagree.

New to GoSQLX? Start with [Getting Started](GETTING_STARTED.md), then pick a task guide such as [Parse PostgreSQL in Go](guides/parse-postgresql-in-go.md) or [Extract table names from SQL in Go](guides/extract-table-names-from-sql-in-go.md).

## Packages

| Package | Import path | Use it for |
|---|---|---|
| [gosqlx](api/gosqlx.md) | `pkg/gosqlx` | Parsing, validation, formatting, linting and metadata extraction with pooling handled for you |
| [tokenizer](api/tokenizer.md) | `pkg/sql/tokenizer` | Zero-copy lexing of SQL bytes into tokens |
| [parser](api/parser.md) | `pkg/sql/parser` | Building an AST from tokens |
| [ast](api/ast.md) | `pkg/sql/ast` | Statement and expression node types, pools and visitors |
| [keywords](api/keywords.md) | `pkg/sql/keywords` | Keyword tables and dialect identifiers |
| [models](api/models.md) | `pkg/models` | Tokens, spans and source locations |
| [errors](api/errors.md) | `pkg/errors` | Structured errors with codes, positions and hints |
| [metrics](api/metrics.md) | `pkg/metrics` | Production counters and timings |
| [security](api/security.md) | `pkg/sql/security` | SQL injection pattern detection |
| [highlight](api/highlight.md) | `pkg/highlight` | Dialect-aware SQL syntax highlighting as spans, ANSI, HTML and CSS |
| [linter](api/linter.md) | `pkg/linter` | The lint engine and its rules |
| [lsp](api/lsp.md) | `pkg/lsp` | The Language Server Protocol server |
| [mcp](api/mcp.md) | `pkg/mcp` | The Model Context Protocol server |
| [config](api/config.md) | `pkg/config` | Configuration loading for the CLI, LSP and library |

All import paths are relative to `github.com/ajitpratap0/GoSQLX/`.

## High-Level API

Moved to the [gosqlx package reference](api/gosqlx.md).

## Tokenizer API

Moved to the [tokenizer package reference](api/tokenizer.md).

## Parser API

Moved to the [parser package reference](api/parser.md).

## AST API

Moved to the [ast package reference](api/ast.md).

## Keywords Package

Moved to the [keywords package reference](api/keywords.md).

## Models

Moved to the [models package reference](api/models.md).

## Error Handling

Moved to the [errors package reference](api/errors.md). Every error code is listed in [Error Codes](ERROR_CODES.md).

## Metrics Package

Moved to the [metrics package reference](api/metrics.md).

## Security Package

Moved to the [security package reference](api/security.md).

## Highlight Package

Moved to the [highlight package reference](api/highlight.md). The guide with examples is [Syntax Highlighting](HIGHLIGHTING.md).

## Linter Package

Moved to the [linter package reference](api/linter.md). Every rule is listed in [Linting Rules](LINTING_RULES.md).

## LSP Package

Moved to the [lsp package reference](api/lsp.md).

## MCP Package

Moved to the [mcp package reference](api/mcp.md).

## Configuration Package

Moved to the [config package reference](api/config.md).

## Performance Considerations

### Object Pooling

**Always use `defer` with pool return functions:**

```go
// Tokenizer
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)

// Parser
p := parser.NewParser()
defer p.Release()

// AST
astObj := ast.NewAST()
defer ast.ReleaseAST(astObj)
```

### Batch Processing

Use batch functions for multiple queries:

```go
// Reuses pooled objects across the batch
asts, err := gosqlx.ParseMultiple(queries)

// More efficient validation
err := gosqlx.ValidateMultiple(queries)
```

### Context and Timeouts

Use context for long-running operations:

```go
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()

astNode, err := gosqlx.ParseWithContext(ctx, complexSQL)
```

For measured throughput and latency, see the [benchmarks page](https://gosqlx.dev/benchmarks/), which labels every number with its stage, hardware and Go version.

## Complete Example

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/security"
    "github.com/ajitpratap0/GoSQLX/pkg/metrics"
)

func main() {
    // Enable metrics
    metrics.Enable()
    defer func() {
        stats := metrics.GetStats()
        fmt.Printf("Tokenized %d times (errors: %d)\n",
            stats.TokenizeOperations, stats.TokenizeErrors)
    }()

    sql := `
        -- PostgreSQL features demonstration
        WITH RECURSIVE active_users AS (
            SELECT id, name, manager_id, 1 as level
            FROM employees
            WHERE active = true AND manager_id IS NULL

            UNION ALL

            SELECT e.id, e.name, e.manager_id, au.level + 1
            FROM employees e
            INNER JOIN active_users au ON e.manager_id = au.id
            WHERE au.level < 10
        )
        SELECT DISTINCT ON (dept_id)
               u.id,
               u.name,
               COUNT(o.id) FILTER (WHERE o.status = 'completed') as completed_orders,
               STRING_AGG(o.product, ', ' ORDER BY o.date DESC NULLS LAST) as recent_products,
               ROW_NUMBER() OVER (PARTITION BY u.dept_id ORDER BY COUNT(o.id) DESC) as dept_rank,
               u.metadata->>'email' as email,
               u.metadata->'address'->>'city' as city
        FROM active_users u
        LEFT JOIN LATERAL (
            SELECT * FROM orders
            WHERE user_id = u.id
            ORDER BY order_date DESC
            LIMIT 5
        ) o ON true
        WHERE u.created_at >= '2024-01-01'
        GROUP BY u.id, u.name, u.dept_id, u.metadata
        HAVING COUNT(o.id) > 5
        ORDER BY dept_id, completed_orders DESC NULLS LAST
        FETCH FIRST 10 ROWS WITH TIES
    `

    // Parse SQL with timeout
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()

    astNode, err := gosqlx.ParseWithContext(ctx, sql)
    if err != nil {
        log.Fatal("Parse error:", err)
    }
    defer ast.ReleaseAST(astNode)

    // Security scan
    scanner := security.NewScanner()
    secResults := scanner.Scan(astNode)
    if secResults.HasCritical() {
        fmt.Println("CRITICAL SECURITY ISSUES FOUND:")
        for _, f := range secResults.Findings {
            if f.Severity == security.SeverityCritical {
                fmt.Printf("  - [%s] %s: %s\n", f.Severity, f.Pattern, f.Description)
            }
        }
    } else {
        fmt.Println("Security scan: CLEAN")
    }

    // Lint SQL
    lintResult, err := gosqlx.Lint(sql)
    if err != nil {
        log.Fatal(err)
    }

    if len(lintResult.Violations) > 0 {
        fmt.Printf("\nLinting violations: %d\n", len(lintResult.Violations))
        for _, v := range lintResult.Violations {
            fmt.Printf("  [%s] %s at line %d\n", v.Rule, v.Message, v.Location.Line)
        }
    } else {
        fmt.Println("Linting: PASSED")
    }

    // Analyze AST structure
    if len(astNode.Statements) > 0 {
        if stmt, ok := astNode.Statements[0].(*ast.SelectStatement); ok {
            fmt.Printf("\nQuery Analysis:\n")
            fmt.Printf("  Columns: %d\n", len(stmt.Columns))
            fmt.Printf("  DISTINCT ON: %v\n", len(stmt.DistinctOnColumns) > 0)

            if stmt.With != nil {
                fmt.Printf("  CTEs: %d (Recursive: %v)\n",
                    len(stmt.With.CTEs), stmt.With.Recursive)
            }

            // Window functions and FILTER clauses sit on the function calls
            windowFuncs, hasFilter := 0, false
            for _, col := range stmt.Columns {
                if aliased, ok := col.(*ast.AliasedExpression); ok {
                    col = aliased.Expr
                }
                if fc, ok := col.(*ast.FunctionCall); ok {
                    if fc.Over != nil {
                        windowFuncs++
                    }
                    if fc.Filter != nil {
                        hasFilter = true
                    }
                }
            }
            fmt.Printf("  Window Functions: %d\n", windowFuncs)
            fmt.Printf("  FILTER Clause: %v\n", hasFilter)

            // LATERAL is recorded on the joined table
            hasLateral := false
            for _, join := range stmt.Joins {
                if join.Right.Lateral {
                    hasLateral = true
                    break
                }
            }
            fmt.Printf("  LATERAL JOIN: %v\n", hasLateral)

            if stmt.Fetch != nil && stmt.Fetch.FetchValue != nil {
                fmt.Printf("  FETCH FIRST: %d rows (WITH TIES: %v)\n",
                    *stmt.Fetch.FetchValue, stmt.Fetch.WithTies)
            }
        }
    }

    fmt.Println("\nSQL parsed, validated, and analyzed successfully!")
}
```

**Output:**
```
Security scan: CLEAN

Linting violations: 11
  [L001] Line has trailing whitespace at line 35
  [L007] Keyword 'as' should be uppercase: 'AS' at line 4
  [L007] Keyword 'true' should be uppercase: 'TRUE' at line 6
  [L007] Keyword 'as' should be uppercase: 'AS' at line 18
  [L007] Keyword 'as' should be uppercase: 'AS' at line 19
  [L007] Keyword 'as' should be uppercase: 'AS' at line 20
  [L007] Keyword 'as' should be uppercase: 'AS' at line 21
  [L007] Keyword 'as' should be uppercase: 'AS' at line 22
  [L007] Keyword 'true' should be uppercase: 'TRUE' at line 29
  [L016] SELECT * fetches all columns; specify only needed columns at line 25
  [L030] DISTINCT on 7 columns is expensive and may indicate a missing GROUP BY or join issue at line 15

Query Analysis:
  Columns: 7
  DISTINCT ON: true
  CTEs: 1 (Recursive: true)
  Window Functions: 1
  FILTER Clause: true
  LATERAL JOIN: true
  FETCH FIRST: 10 rows (WITH TIES: true)

SQL parsed, validated, and analyzed successfully!
Tokenized 2 times (errors: 0)
```

## Additional Resources

- [Getting Started](GETTING_STARTED.md): install and parse your first query
- [Usage Guide](USAGE_GUIDE.md): patterns for services and batch jobs
- [SQL Compatibility](SQL_COMPATIBILITY.md): dialect and feature coverage
- [Error Codes](ERROR_CODES.md): every error code with causes and fixes
- [Linting Rules](LINTING_RULES.md): all built-in lint rules
- [Configuration](CONFIGURATION.md): the `.gosqlx.yml` file
- [Benchmarks](https://gosqlx.dev/benchmarks/): measured performance with stage, hardware and Go version
- [Examples](https://github.com/ajitpratap0/GoSQLX/tree/main/examples): runnable programs
