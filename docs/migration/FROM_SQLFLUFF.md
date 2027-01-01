# Migrating from SQLFluff to GoSQLX

This guide is for teams that use [SQLFluff](https://sqlfluff.com/) and want to move some or all of their checks to GoSQLX. It maps commands, rules and settings, and explains when to keep SQLFluff.

**See also:** [GoSQLX vs SQLFluff: when to pick each](https://gosqlx.dev/compare/sqlfluff/)

## Should You Migrate?

SQLFluff is a linter and formatter written in Python. GoSQLX is a parser library written in Go, with a linter, a formatter and a command-line tool built on it.

**Move to GoSQLX if:**

- You want one binary in CI, without a Python environment.
- You want to lint, format or parse SQL inside a Go program.
- Your SQL files are plain SQL in a [supported dialect](../SQL_COMPATIBILITY.md).

**Stay with SQLFluff if:**

- Your SQL contains Jinja or dbt templates. GoSQLX parses plain SQL only.
- You use a dialect that GoSQLX does not cover, such as Databricks, Trino or Teradata.
- You depend on its larger rule set, or on switching rules on and off from the command line.

You can also use both: GoSQLX for a fast syntax check on every commit, and SQLFluff for its style rules.

## Command Mapping

| SQLFluff | GoSQLX |
|----------|--------|
| `sqlfluff parse query.sql` | `gosqlx parse query.sql` |
| `sqlfluff lint models/` | `gosqlx lint -r models/` |
| `sqlfluff fix query.sql` | `gosqlx lint --auto-fix query.sql` |
| `sqlfluff format query.sql` | `gosqlx format -i query.sql` |
| `sqlfluff lint --dialect postgres` | `gosqlx lint --dialect postgresql` |

`gosqlx validate` checks syntax only. `gosqlx format --check` fails if a file is not formatted, which is useful in CI.

`gosqlx lint` exits with an error for violations of error severity and for syntax errors. Add `--fail-on-warn` to fail on warnings too.

## Rule Mapping

GoSQLX has 30 rules. The rules below check something similar to a SQLFluff rule, but not always in exactly the same way:

| SQLFluff | GoSQLX |
|----------|--------|
| LT01 (spacing) | [L001](../LINTING_RULES.md#l001-trailing-whitespace) trailing whitespace, [L010](../LINTING_RULES.md#l010-redundant-whitespace) redundant whitespace |
| LT02 (indentation) | [L002](../LINTING_RULES.md#l002-mixed-indentation) mixed indentation, [L004](../LINTING_RULES.md#l004-indentation-depth) indentation depth |
| LT04 (commas) | [L008](../LINTING_RULES.md#l008-comma-placement) comma placement |
| LT05 (long lines) | [L005](../LINTING_RULES.md#l005-long-lines) long lines |
| LT15 (blank lines) | [L003](../LINTING_RULES.md#l003-consecutive-blank-lines) consecutive blank lines |
| CP01 (keyword case) | [L007](../LINTING_RULES.md#l007-keyword-case-consistency) keyword case |
| AL01, AL02 (aliases) | [L009](../LINTING_RULES.md#l009-aliasing-consistency) aliasing consistency |
| AM02 (bare `UNION`) | [L027](../LINTING_RULES.md#l027-union-instead-of-union-all) `UNION` instead of `UNION ALL` |
| AM04 (unknown column count) | [L016](../LINTING_RULES.md#l016-select-star) `SELECT *` |
| AM08 (join without a condition) | [L023](../LINTING_RULES.md#l023-implicit-cross-join) implicit cross join |
| AM09 (`LIMIT` without `ORDER BY`) | [L028](../LINTING_RULES.md#l028-missing-order-by-with-limit) missing `ORDER BY` |
| RF04 (keywords as identifiers) | [L025](../LINTING_RULES.md#l025-reserved-keyword-identifier) reserved keyword identifier |

GoSQLX also has rules for risky statements, such as [L011](../LINTING_RULES.md#l011-delete-without-where) `DELETE` without `WHERE`.

Two differences matter when you plan the move:

- **Which rules run:** `gosqlx lint` runs the style rules L001 to L010. Add `--profile full` to run all 30.
- **Which rules can fix:** L001, L002, L003, L006, L007, L008 and L010 can change the file, L021 too with `--profile full`, and L009 inserts `AS` when you set `as: explicit`. `gosqlx format` takes care of most other layout.

## Configuration

A `.sqlfluff` file like this:

```ini
[sqlfluff]
dialect = postgres
max_line_length = 100

[sqlfluff:indentation]
tab_space_size = 4

[sqlfluff:rules:capitalisation.keywords]
capitalisation_policy = upper
```

becomes this `.gosqlx.yml`:

```yaml
format:
  indent: 4
  uppercase_keywords: true
  max_line_length: 100

validate:
  dialect: postgresql

rules:
  L005:
    params:
      max_length: 100
  L007:
    params:
      case: upper
```

The dialect also applies to `gosqlx lint`. `exclude_rules` becomes `enabled: false` under the rule, and `.sqlfluffignore` becomes the `ignore` list. Replace `-- noqa: LT05` with [`-- gosqlx:ignore L005`](../LINTING_RULES.md#ignore-comments); `noqa` comments have no effect. See [Configuration](../CONFIGURATION.md) for all options.

## Pre-commit

Install `gosqlx` first, then replace the SQLFluff hooks in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: gosqlx-lint
        name: Lint SQL
        entry: gosqlx lint
        language: system
        files: \.sql$
      - id: gosqlx-format
        name: Check SQL formatting
        entry: gosqlx format --check
        language: system
        files: \.sql$
```

## CI

On GitHub Actions, use the GoSQLX action:

```yaml
name: SQL
on: [pull_request]
jobs:
  sql:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ajitpratap0/GoSQLX@v1
        with:
          files: "**/*.sql"
          dialect: postgresql
          lint: true
          format-check: true
```

The [CI guide](../guides/lint-sql-in-ci.md) covers other CI systems and the exit codes.

## Lint from Go

If you call SQLFluff's Python API, this is the equivalent in Go. It runs all 30 rules:

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    result, err := gosqlx.Lint("SELECT * FROM users LIMIT 10")
    if err != nil {
        log.Fatal(err)
    }
    for _, v := range result.Violations {
        fmt.Printf("%s at line %d: %s\n", v.Rule, v.Location.Line, v.Message)
    }
}
```

To apply the rule settings of `.gosqlx.yml`, use [`pkg/linter` with `pkg/linter/config`](../api/linter.md). You can write your own rules with the `linter.Rule` interface.

## Templated SQL

GoSQLX cannot read Jinja or dbt templates. Compile them first, and check the result:

```bash
dbt compile
gosqlx validate -r --dialect postgresql target/compiled/
```

Violations then point to lines in the compiled files, not in your models.

## Migration Checklist

- [ ] Run `gosqlx validate -r` on your SQL with the right `--dialect`, and collect the files it rejects.
- [ ] Check that the rules you rely on are in the mapping above.
- [ ] Move your settings to `.gosqlx.yml`.
- [ ] Run `gosqlx format -i` once and commit the result separately, because its layout differs from SQLFluff's.
- [ ] Replace the pre-commit hooks and the CI step.
- [ ] Remove Python from the CI job if nothing else needs it.
