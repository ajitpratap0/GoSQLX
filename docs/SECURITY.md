# GoSQLX Security Documentation

This page describes how GoSQLX handles untrusted input, what the injection scanner can and cannot find, and how the project checks its own code. To report a vulnerability, follow the [security policy](https://github.com/ajitpratap0/GoSQLX/blob/main/SECURITY.md).

## What GoSQLX Does with SQL

GoSQLX reads SQL text and builds a syntax tree. It never connects to a database or runs a query, so parsing a harmful query does not execute it. The risks that remain are input that uses too much memory or time, and code that trusts a query because it parsed. Valid syntax does not mean that a query is safe to run.

## Built-in Limits

| Limit | Value |
|-------|-------|
| Input size per query (`tokenizer.MaxInputSize`) | 10 MB |
| Tokens per query (`tokenizer.MaxTokens`) | 1,000,000 |
| Nesting depth (`parser.MaxRecursionDepth`) | 100 |
| Input size for the injection scanner (`security.MaxScanInputSize`) | 10 MB |

Input over a limit returns an error. The scanner reports an `INPUT_TOO_LARGE` finding instead. The limits are constants, so set a lower one in your own code if your queries are small.

## SQL Injection Detection

The `pkg/sql/security` package looks for known injection patterns. Use `ScanSQL` for text and `Scan` for a parsed tree. Each can find patterns that the other cannot see:

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

func main() {
    sql := "SELECT * FROM users WHERE id = 1 OR 1=1"
    scanner := security.NewScanner()

    result := scanner.ScanSQL(sql)
    for _, f := range result.Findings {
        fmt.Printf("%s %s: %s\n", f.Severity, f.Pattern, f.Description)
    }

    tree, err := gosqlx.Parse(sql)
    if err != nil {
        log.Fatal(err)
    }
    if scanner.Scan(tree).HasHighOrAbove() {
        fmt.Println("rejected")
    }
}
```

The scanner reports these patterns:

| Pattern | What it finds |
|---------|---------------|
| `TAUTOLOGY` | Conditions that are always true, such as `1=1`, `'a'='a'`, `OR TRUE` or `AND 1=1` |
| `COMMENT_BYPASS` | Comments used to cut off the rest of a query |
| `STACKED_QUERY` | A second, destructive statement after the first |
| `UNION_BASED` | `UNION SELECT` used to read other data |
| `UNION_INJECTION` | `UNION` with system tables or `NULL` padding |
| `UNION_GENERIC` | Any other `UNION SELECT`, which can be legitimate |
| `TIME_BASED` | Delay functions such as `SLEEP` or `pg_sleep` |
| `BOOLEAN_BASED` | Conditions that test data one bit at a time |
| `OUT_OF_BAND` | Functions that send data to files or the network |
| `DANGEROUS_FUNCTION` | Functions that can run commands or dynamic SQL |
| `INPUT_TOO_LARGE` | Input over the size limit, which was not scanned |

Findings have a severity of `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. See the [security package reference](api/security.md) for the full API.

### What the Scanner Cannot Do

The scanner matches patterns. It can miss an unusual attack, and it can report a legitimate query, for example one with `UNION`. A clean result does not prove that a query is safe. Protect your database with parameterized queries and an account that has only the permissions it needs, and use the scanner as an extra check.

## File Checks in the CLI

The CLI checks the size of each SQL file before reading it. It reads at most one byte beyond the limit to detect files that grow during the read. Set `validate.security.max_file_size` in [the CLI configuration](CONFIGURATION.md) to lower the 10 MiB limit.

The table shows examples of file checks and their error messages.

| Input | Example message |
|-------|-----------------|
| Paths with several `..` parts | `path traversal detected: multiple '..' sequences in path` |
| Symbolic links | `symlinks are not allowed for security reasons` |
| Extensions other than `.sql`, `.txt` or none | `unsupported file extension: .sh (allowed: [.sql .txt ])` |
| Files over the configured limit (10 MiB by default) | `file too large: 11000000 bytes (max 10485760 bytes)` |
| Devices, directories and other special files | `not a regular file: /dev/null` |

## Advice for Your Own Service

- Set a size limit and a timeout for each query. The [production guide](PRODUCTION_GUIDE.md) has an example.
- Do not send the full error to untrusted clients, because it contains part of the query. `gosqlx.ErrorCode` returns only the code.
- Do not write full queries to logs if they can hold personal data. Log the [fingerprint](FEATURE_TOUR.md#fingerprinting) instead.
- Never pass user input to functions that take raw SQL, such as `transform.AddWhereFromSQL`.

## How the Project Checks Its Code

- **Tests:** the test suite runs with Go's race detector. The tokenizer, the parser and the scanner also have fuzz tests. CI replays their example inputs with the other tests. It also generates new inputs for a short time for the tokenizer, the scanner and the fingerprint code, but not for the parser.
- **Code scanning:** GoSec looks for insecure code, and govulncheck looks for known vulnerabilities in Go dependencies.
- **Dependencies:** Trivy scans dependencies and configuration files, a review step checks new dependencies in pull requests, and Dependabot proposes updates.

The scans run on changes and once a week. Their setup is in [`security.yml`](https://github.com/ajitpratap0/GoSQLX/blob/main/.github/workflows/security.yml), and the [setup guide](SECURITY_SETUP.md) explains how to maintain it.

To run the main checks yourself:

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...

go install github.com/securego/gosec/v2/cmd/gosec@latest
gosec -severity=medium -confidence=medium ./...
```
