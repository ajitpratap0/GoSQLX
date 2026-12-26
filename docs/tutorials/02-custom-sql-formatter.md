# Build a Custom SQL Formatter

## What You'll Build

In this tutorial, you'll create a SQL formatter that enforces your team's coding standards. This tool will:

- Format SQL with custom indentation and keyword casing rules
- Support configuration files for team-wide consistency
- Integrate with pre-commit hooks and CI/CD
- Provide both in-place file modification and stdout output

**Time to Complete**: ~30 minutes

## What You'll Learn

- How to read a GoSQLX AST and write it back as SQL
- Implementing custom formatting rules
- Building configurable CLI tools
- Integration with development workflows

## Prerequisites

- Go 1.27 or higher installed
- Completion of the SQL Validator tutorial (recommended but not required)
- Basic understanding of SQL formatting preferences
- GoSQLX installed: `go get github.com/ajitpratap0/GoSQLX`

## Step 1: Understanding SQL Formatting

Good SQL formatting improves readability and maintainability. Common formatting preferences include:

- **Keyword casing**: UPPER or lower case for SQL keywords
- **Indentation**: 2 or 4 spaces, or tabs
- **Comma placement**: Leading or trailing in SELECT lists
- **Condition layout**: One `AND` condition per line in `WHERE`

Example of unformatted SQL:
```sql
select id,name,email from users where active=true and role in ('admin','user') order by created_at desc;
```

After formatting:
```sql
SELECT
    id
    , name
    , email
FROM users
WHERE
    active = true
    AND role IN ('admin', 'user')
ORDER BY created_at DESC;
```

## Step 2: Project Setup

Create a new directory for your formatter:

```bash
mkdir sql-formatter
cd sql-formatter
go mod init sql-formatter
go get github.com/ajitpratap0/GoSQLX
```

## Step 3: Define Configuration

Create `config.go` to define formatting rules:

```go
package main

import (
    "encoding/json"
    "errors"
    "fmt"
    "io/fs"
    "os"
    "path/filepath"
)

// FormatterConfig holds all formatting preferences
type FormatterConfig struct {
    // Keyword casing: "upper" or "lower"
    KeywordCase string `json:"keyword_case"`

    // Indentation: number of spaces (use 0 for tabs)
    IndentSpaces int `json:"indent_spaces"`

    // Comma style: "leading" or "trailing"
    CommaStyle string `json:"comma_style"`
}

// DefaultConfig returns the default formatting configuration
func DefaultConfig() FormatterConfig {
    return FormatterConfig{
        KeywordCase:  "upper",
        IndentSpaces: 4,
        CommaStyle:   "leading",
    }
}

// Validate reports settings the formatter does not know
func (c FormatterConfig) Validate() error {
    if c.KeywordCase != "upper" && c.KeywordCase != "lower" {
        return fmt.Errorf("keyword_case must be upper or lower, got %q", c.KeywordCase)
    }
    if c.CommaStyle != "leading" && c.CommaStyle != "trailing" {
        return fmt.Errorf("comma_style must be leading or trailing, got %q", c.CommaStyle)
    }
    if c.IndentSpaces < 0 {
        return fmt.Errorf("indent_spaces must not be negative, got %d", c.IndentSpaces)
    }
    return nil
}

// LoadConfig loads configuration from a JSON file. Settings missing from the
// file keep their defaults, and a missing file means all defaults.
func LoadConfig(filePath string) (FormatterConfig, error) {
    config := DefaultConfig()

    data, err := os.ReadFile(filepath.Clean(filePath))
    if errors.Is(err, fs.ErrNotExist) {
        return config, nil
    }
    if err != nil {
        return FormatterConfig{}, err
    }

    if err := json.Unmarshal(data, &config); err != nil {
        return FormatterConfig{}, err
    }
    return config, config.Validate()
}

// SaveConfig saves configuration to a JSON file
func SaveConfig(config FormatterConfig, filePath string) error {
    data, err := json.MarshalIndent(config, "", "  ")
    if err != nil {
        return err
    }

    return os.WriteFile(filePath, append(data, '\n'), 0600)
}
```

## Step 4: Create the Formatter Core

`FormatStatement` and `FormatExpression` from `pkg/formatter` can already write every statement and expression GoSQLX parses. The custom part is the layout of a `SELECT`: one column per line, your comma style, and one line per `AND` condition.

A custom layout must never lose part of a query. `sameStatement` guards against that: it parses the new text and compares it with the original. If a clause is missing, for example a `WITH` or an `OFFSET` that `formatSelect` does not write, the formatter uses the built-in layout for that statement instead.

Create `formatter.go`:

```go
package main

import (
    "context"
    "fmt"
    "strconv"
    "strings"

    "github.com/ajitpratap0/GoSQLX/pkg/formatter"
    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Formatter handles SQL formatting with custom rules
type Formatter struct {
    config FormatterConfig
}

// NewFormatter creates a new formatter with the given configuration
func NewFormatter(config FormatterConfig) *Formatter {
    return &Formatter{config: config}
}

// Format formats SQL according to the configuration
func (f *Formatter) Format(sql string) (string, error) {
    parsed, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithComments())
    if err != nil {
        return "", fmt.Errorf("parse error: %w", err)
    }
    defer parsed.Release()
    tree := parsed.Raw()

    // The custom layout below does not place comments, so leave them to the
    // GoSQLX formatter, which keeps them.
    if len(tree.Comments) > 0 {
        return formatter.FormatAST(tree, f.options()) + "\n", nil
    }

    var out strings.Builder
    for _, stmt := range tree.Statements {
        out.WriteString(f.formatStatement(stmt))
        out.WriteString(";\n")
    }
    return out.String(), nil
}

// formatStatement uses the custom layout for the SELECT statements it can
// write completely, and the GoSQLX formatter for everything else.
func (f *Formatter) formatStatement(stmt ast.Statement) string {
    if sel, ok := stmt.(*ast.SelectStatement); ok {
        if text := f.formatSelect(sel); sameStatement(sel, text) {
            return text
        }
    }
    return formatter.FormatStatement(stmt, f.options())
}

// sameStatement reports whether text still means what sel meant: it parses,
// and both give the same SQL when GoSQLX writes them (ignoring keyword case).
// A clause formatSelect does not know about would be missing from text and
// fail this check.
func sameStatement(sel *ast.SelectStatement, text string) bool {
    tree, err := gosqlx.Parse(text)
    if err != nil || len(tree.Statements) != 1 {
        return false
    }
    again, ok := tree.Statements[0].(*ast.SelectStatement)
    return ok && strings.EqualFold(again.SQL(), sel.SQL())
}

// formatSelect writes the common SELECT clauses in the team's layout
func (f *Formatter) formatSelect(stmt *ast.SelectStatement) string {
    lines := []string{f.keyword("SELECT")}
    lines = append(lines, f.columnLines(stmt.Columns)...)

    if len(stmt.From) > 0 {
        tables := make([]string, len(stmt.From))
        for i, table := range stmt.From {
            tables[i] = f.tableName(table)
        }
        lines = append(lines, f.keyword("FROM")+" "+strings.Join(tables, ", "))
    }

    for _, join := range stmt.Joins {
        line := f.keyword(join.Type+" JOIN") + " " + f.tableName(join.Right)
        if join.Condition != nil {
            line += " " + f.keyword("ON") + " " + f.expression(join.Condition)
        }
        lines = append(lines, line)
    }

    if stmt.Where != nil {
        lines = append(lines, f.keyword("WHERE"))
        for i, condition := range splitAnd(stmt.Where) {
            prefix := ""
            if i > 0 {
                prefix = f.keyword("AND") + " "
            }
            lines = append(lines, f.indent()+prefix+f.expression(condition))
        }
    }

    if len(stmt.GroupBy) > 0 {
        lines = append(lines, f.keyword("GROUP BY")+" "+f.expressionList(stmt.GroupBy))
    }

    if stmt.Having != nil {
        lines = append(lines, f.keyword("HAVING")+" "+f.expression(stmt.Having))
    }

    if len(stmt.OrderBy) > 0 {
        items := make([]string, len(stmt.OrderBy))
        for i, item := range stmt.OrderBy {
            items[i] = f.expression(item.Expression)
            if !item.Ascending {
                items[i] += " " + f.keyword("DESC")
            }
        }
        lines = append(lines, f.keyword("ORDER BY")+" "+strings.Join(items, ", "))
    }

    if stmt.Limit != nil {
        lines = append(lines, f.keyword("LIMIT")+" "+strconv.Itoa(*stmt.Limit))
    }

    return strings.Join(lines, "\n")
}

// columnLines puts each column on its own line with the configured commas
func (f *Formatter) columnLines(columns []ast.Expression) []string {
    lines := make([]string, len(columns))
    for i, column := range columns {
        text := f.expression(column)
        switch {
        case f.config.CommaStyle == "leading" && i > 0:
            text = ", " + text
        case f.config.CommaStyle == "trailing" && i < len(columns)-1:
            text += ","
        }
        lines[i] = f.indent() + text
    }
    return lines
}

// splitAnd returns the conditions joined by top-level ANDs, left to right
func splitAnd(expr ast.Expression) []ast.Expression {
    if and, ok := expr.(*ast.BinaryExpression); ok && strings.EqualFold(and.Operator, "AND") {
        return append(splitAnd(and.Left), splitAnd(and.Right)...)
    }
    return []ast.Expression{expr}
}

// tableName writes a table and its alias
func (f *Formatter) tableName(table ast.TableReference) string {
    if table.Alias == "" {
        return table.Name
    }
    return table.Name + " " + table.Alias
}

// expression lets GoSQLX write an expression, so every operator, function and
// subquery it can parse is covered.
func (f *Formatter) expression(expr ast.Expression) string {
    options := f.options()
    options.NewlinePerClause = false
    return formatter.FormatExpression(expr, options)
}

func (f *Formatter) expressionList(list []ast.Expression) string {
    items := make([]string, len(list))
    for i, expr := range list {
        items[i] = f.expression(expr)
    }
    return strings.Join(items, ", ")
}

// options translates the configuration for the GoSQLX formatter
func (f *Formatter) options() ast.FormatOptions {
    options := ast.ReadableStyle()
    options.AddSemicolon = false
    options.IndentWidth = f.config.IndentSpaces
    if f.config.IndentSpaces == 0 {
        options.IndentStyle = ast.IndentTabs
        options.IndentWidth = 1
    }
    options.KeywordCase = ast.KeywordUpper
    if f.config.KeywordCase == "lower" {
        options.KeywordCase = ast.KeywordLower
    }
    return options
}

// keyword writes a keyword with the configured casing
func (f *Formatter) keyword(word string) string {
    if f.config.KeywordCase == "lower" {
        return strings.ToLower(word)
    }
    return strings.ToUpper(word)
}

// indent returns one level of indentation
func (f *Formatter) indent() string {
    if f.config.IndentSpaces == 0 {
        return "\t"
    }
    return strings.Repeat(" ", f.config.IndentSpaces)
}
```

## Step 5: Create the CLI Interface

Create `main.go`:

```go
package main

import (
    "fmt"
    "os"
    "path/filepath"
)

func main() {
    if len(os.Args) < 2 {
        printUsage()
        os.Exit(1)
    }

    command := os.Args[1]

    switch command {
    case "format":
        formatCommand()
    case "init":
        initCommand()
    case "help":
        printUsage()
    default:
        fmt.Printf("Unknown command: %s\n", command)
        printUsage()
        os.Exit(1)
    }
}

func printUsage() {
    fmt.Println("SQL Formatter - Format SQL files with custom rules")
    fmt.Println("\nUsage:")
    fmt.Println("  sql-formatter format [options] <file>")
    fmt.Println("  sql-formatter init")
    fmt.Println("  sql-formatter help")
    fmt.Println("\nFormat Options:")
    fmt.Println("  -i           Format file in-place")
    fmt.Println("  -c <config>  Use custom config file (default: .sqlformat.json)")
    fmt.Println("\nExamples:")
    fmt.Println("  sql-formatter format query.sql")
    fmt.Println("  sql-formatter format -i query.sql")
    fmt.Println("  sql-formatter format -c myconfig.json query.sql")
    fmt.Println("  sql-formatter init  # Create default config file")
}

func initCommand() {
    configPath := ".sqlformat.json"

    // Check if config already exists
    if _, err := os.Stat(configPath); err == nil {
        fmt.Printf("Config file already exists: %s\n", configPath)
        fmt.Println("Delete it first or use a different name.")
        os.Exit(1)
    }

    // Save default config
    config := DefaultConfig()
    if err := SaveConfig(config, configPath); err != nil {
        fmt.Printf("Error creating config: %v\n", err)
        os.Exit(1)
    }

    fmt.Printf("Created default config file: %s\n", configPath)
    fmt.Println("Edit this file to customize formatting rules.")
}

func formatCommand() {
    var (
        inPlace    bool
        configPath string
        filePath   string
    )

    // Parse arguments
    configPath = ".sqlformat.json"
    args := os.Args[2:]

    for i := 0; i < len(args); i++ {
        arg := args[i]
        switch arg {
        case "-i":
            inPlace = true
        case "-c":
            if i+1 >= len(args) {
                fmt.Println("Error: -c requires a config file path")
                os.Exit(1)
            }
            configPath = args[i+1]
            i++
        default:
            filePath = arg
        }
    }

    if filePath == "" {
        fmt.Println("Error: No file specified")
        printUsage()
        os.Exit(1)
    }

    // Load configuration
    config, err := LoadConfig(configPath)
    if err != nil {
        fmt.Printf("Error loading config: %v\n", err)
        os.Exit(1)
    }

    // Read SQL file
    content, err := os.ReadFile(filepath.Clean(filePath))
    if err != nil {
        fmt.Printf("Error reading file: %v\n", err)
        os.Exit(1)
    }

    // Format SQL
    formatter := NewFormatter(config)
    formatted, err := formatter.Format(string(content))
    if err != nil {
        fmt.Printf("Error formatting SQL: %v\n", err)
        os.Exit(1)
    }

    // Output or write to file
    if inPlace {
        if err := os.WriteFile(filePath, []byte(formatted), 0600); err != nil {
            fmt.Printf("Error writing file: %v\n", err)
            os.Exit(1)
        }
        fmt.Printf("Formatted: %s\n", filePath)
    } else {
        fmt.Print(formatted)
    }
}
```

## Step 6: Build and Test

Build your formatter:

```bash
go build -o sql-formatter
```

Initialize a config file:

```bash
./sql-formatter init
```

Create a test SQL file `test.sql`:

```sql
select id,name,email from users where active=true and role in('admin','user')order by created_at desc;
```

Format it:

```bash
./sql-formatter format test.sql
```

Expected output:
```sql
SELECT
    id
    , name
    , email
FROM users
WHERE
    active = true
    AND role IN ('admin', 'user')
ORDER BY created_at DESC;
```

Format in-place:

```bash
./sql-formatter format -i test.sql
cat test.sql
```

## Step 7: Customize Configuration

Edit `.sqlformat.json` to change formatting style:

```json
{
  "keyword_case": "lower",
  "indent_spaces": 2,
  "comma_style": "trailing"
}
```

Now formatting the same SQL produces:

```sql
select
  id,
  name,
  email
from users
where
  active = true
  and role in ('admin', 'user')
order by created_at desc;
```

## Step 8: Pre-commit Hook Integration

Put `sql-formatter` on your `PATH`. It takes one file at a time, so the hook loops over the filenames that pre-commit supplies. Create `.pre-commit-config.yaml` with the following contents.

```yaml
repos:
  - repo: local
    hooks:
      - id: format-sql
        name: Format SQL Files
        entry: >-
          sh -c 'for file in "$@"; do
            sql-formatter format -i "./$file" || exit 1;
          done' --
        language: system
        files: \.sql$
        pass_filenames: true
```

Alternatively, save this Bash script as `.git/hooks/pre-commit`. It stages each formatted file and stops if a file has unstaged edits to avoid including them in the commit.

```bash
#!/bin/bash
set -eo pipefail

git diff --cached --name-only --diff-filter=ACMR -z -- '*.sql' |
while IFS= read -r -d '' file; do
    if ! git --literal-pathspecs diff --quiet -- "./$file"; then
        echo "Stage or stash unstaged changes in $file first." >&2
        exit 1
    fi
    sql-formatter format -i "./$file"
    git --literal-pathspecs add -- "./$file"
done
```

Make it executable:

```bash
chmod +x .git/hooks/pre-commit
```

## Step 9: CI Integration

Run the check from the project root so the formatter reads your `.sqlformat.json`. Both examples use Bash and check only tracked SQL files, which excludes the separate GoSQLX checkout. A formatter error or a difference in the output fails the job.

### GitHub Actions

Create `.github/workflows/format-sql.yml`:

```yaml
name: Check SQL Formatting

on:
  pull_request:
    branches: [ main, develop ]

jobs:
  check-format:
    runs-on: ubuntu-latest

    steps:
    - uses: actions/checkout@v4

    - name: Set up Go
      uses: actions/setup-go@v5
      with:
        go-version: '1.27'

    - name: Install SQL Formatter
      run: |
        git clone https://github.com/ajitpratap0/GoSQLX.git
        cd GoSQLX/examples/tutorials/02-sql-formatter
        go build -o sql-formatter
        sudo mv sql-formatter /usr/local/bin/

    - name: Check SQL Formatting
      run: |
        set -eo pipefail
        git ls-files -z -- '*.sql' |
        while IFS= read -r -d '' file; do
          sql-formatter format "./$file" | diff -u "./$file" -
        done
```

### GitLab CI

Create `.gitlab-ci.yml`:

```yaml
stages:
  - format-check

check-sql-format:
  stage: format-check
  image: golang:1.27
  script:
    - git clone https://github.com/ajitpratap0/GoSQLX.git
    - cd GoSQLX/examples/tutorials/02-sql-formatter
    - go build -o sql-formatter
    - cd "$CI_PROJECT_DIR"
    - |
      set -eo pipefail
      git ls-files -z -- '*.sql' |
      while IFS= read -r -d '' file; do
        ./GoSQLX/examples/tutorials/02-sql-formatter/sql-formatter format "./$file" | diff -u "./$file" -
      done
  only:
    - merge_requests
```

## Advanced Features

### Add Batch Processing

Process multiple files:

```go
func formatDirectory(dirPath string, config FormatterConfig, inPlace bool) error {
    return filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
        if err != nil {
            return err
        }

        if info.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".sql") {
            return nil
        }

        content, err := os.ReadFile(path)
        if err != nil {
            return err
        }

        formatter := NewFormatter(config)
        formatted, err := formatter.Format(string(content))
        if err != nil {
            fmt.Printf("Error formatting %s: %v\n", path, err)
            return nil // Continue with other files
        }

        if inPlace {
            if err := os.WriteFile(path, []byte(formatted), info.Mode()); err != nil {
                return err
            }
            fmt.Printf("Formatted: %s\n", path)
        } else {
            fmt.Printf("=== %s ===\n%s\n", path, formatted)
        }

        return nil
    })
}
```

## Troubleshooting

### Issue: "Parse error"
**Solution**: The SQL has syntax errors. Run it through the validator from the SQL Validator tutorial first.

### Issue: Formatting changes semantics
**Solution**: `sameStatement` is there to prevent this. If you find a case it misses, please [open an issue](https://github.com/ajitpratap0/GoSQLX/issues) with the query.

### Issue: Config file not found
**Solution**: Run `sql-formatter init` to create a default config file.

### Issue: Inconsistent formatting across team
**Solution**: Commit `.sqlformat.json` to version control and enforce it in CI.

## Next Steps

Now that you have a SQL formatter, you can:

1. **Add more formatting rules**: Lay out CTEs and `UNION` queries your own way instead of using the built-in layout
2. **Create a diff mode**: Show what would change without modifying files
3. **Add auto-fix mode**: Automatically format on file save in your editor
4. **Build a language server**: Integrate with IDEs for real-time formatting

## Full Example

The complete, working code for this tutorial is available at:
`examples/tutorials/02-sql-formatter/`

To run it:

```bash
cd examples/tutorials/02-sql-formatter
go build -o sql-formatter
./sql-formatter init
./sql-formatter format testdata/input.sql
```

## Summary

You've learned how to:
- Build a configurable SQL formatter using GoSQLX AST
- Implement custom formatting rules (keyword casing, indentation, comma style)
- Check that a formatter never drops part of a query
- Create a CLI tool with multiple commands
- Integrate formatting into development workflows (pre-commit hooks, CI/CD)
- Share formatting standards across a team with configuration files

If the built-in layout already suits your team, call `gosqlx.Format` or run `gosqlx format` instead. See [Format SQL in Go](../guides/format-sql-in-go.md).
