# SQL Linter Package

A SQL linting engine with 30 built-in rules (L001-L030) and support for your own. See the [rule reference](../../docs/LINTING_RULES.md).

## Usage

`rules.CoreRules` returns L001-L010 and `rules.FullRules` returns all 30.

```go
package main

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
)

func main() {
	l := linter.New(rules.FullRules(rules.CoreConfig{MaxLineLength: 120, IndentSize: 4})...)

	result := l.LintString("DELETE FROM users", "query.sql")
	if result.Error != nil {
		fmt.Println(result.Error)
		return
	}
	for _, v := range result.Violations {
		fmt.Printf("[%s] line %d: %s\n", v.Rule, v.Location.Line, v.Message)
	}
}
```

`LintFile`, `LintFiles` and `LintDirectory` lint files. `FileResult.TokenizeError` and `ParseError` report SQL that the rules could only partly check.

## Auto-fix

`Fix` applies every automatic fix the rules have, except where a comment silences the finding.

```go
fixed, err := l.Fix(sql)
```

## Ignore comments and settings

`-- gosqlx:ignore L016` silences L016 on its line, or on the next line of SQL when the comment stands alone. `-- gosqlx:ignore-file L016` covers the file, and leaving out the rule IDs covers every rule.

The [config](config) package applies the `rules`, `ignore` and `default_severity` settings of a `.gosqlx.yml` file. See [Linting Rules](../../docs/LINTING_RULES.md#configuration).

## Custom rules

Embed `linter.BaseRule` and implement `Check` and `Fix`. `Check` gets the SQL text, its lines, the tokens and the AST. Tokens and AST are nil when the SQL does not tokenize or parse, and they must not be kept after `Check` returns.

```go
type NoTabs struct{ linter.BaseRule }

func NewNoTabs() *NoTabs {
	return &NoTabs{linter.NewBaseRule("C001", "No Tabs", "Rejects tab characters", linter.SeverityWarning, false)}
}

func (r *NoTabs) Check(ctx *linter.Context) ([]linter.Violation, error) {
	var found []linter.Violation
	for i, line := range ctx.Lines {
		if col := strings.IndexByte(line, '\t'); col >= 0 {
			found = append(found, linter.Violation{
				Rule:     r.ID(),
				RuleName: r.Name(),
				Severity: r.Severity(),
				Message:  "tab character",
				Location: models.Location{Line: i + 1, Column: col + 1},
				Line:     line,
			})
		}
	}
	return found, nil
}

func (r *NoTabs) Fix(content string, _ []linter.Violation) (string, error) { return content, nil }
```

## Command line

```bash
gosqlx lint query.sql                  # L001-L010
gosqlx lint --profile full query.sql   # all 30 rules
gosqlx lint --auto-fix query.sql
```

`--profile` is new in v1.21.0. Exit codes and flags are in the [CLI guide](../../docs/CLI_GUIDE.md).
