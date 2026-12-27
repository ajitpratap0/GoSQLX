# Feature Tour

This page walks through short examples of GoSQLX features: PostgreSQL extensions, security scanning, linting, formatting that keeps comments, transforms, fingerprinting and transpilation. Install GoSQLX first by following [Getting Started](GETTING_STARTED.md).

The formatting, transform and transpilation examples show behaviour released in v1.17.0; the fingerprinting examples show v1.18.0.

## Feature Examples

### PostgreSQL Extensions

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    // Parse PostgreSQL JSON operators
    jsonQuery := `
        SELECT data->>'name' AS name,
               data->'address'->>'city' AS city
        FROM users
        WHERE profile @> '{"role": "admin"}'
    `
    if err := gosqlx.Validate(jsonQuery); err != nil {
        log.Fatal(err)
    }
    fmt.Println("Parsed JSON operator query successfully!")

    // Parse LATERAL JOIN (correlated subquery in FROM clause)
    lateralQuery := `
        SELECT u.name, r.order_date
        FROM users u,
        LATERAL (
            SELECT * FROM orders
            WHERE user_id = u.id
            ORDER BY order_date DESC
            LIMIT 3
        ) r
    `
    if err := gosqlx.Validate(lateralQuery); err != nil {
        log.Fatal(err)
    }
    fmt.Println("Parsed LATERAL JOIN successfully!")

    // Parse DISTINCT ON (PostgreSQL-specific)
    distinctOnQuery := `
        SELECT DISTINCT ON (dept_id) dept_id, name, salary
        FROM employees
        ORDER BY dept_id, salary DESC
    `
    if err := gosqlx.Validate(distinctOnQuery); err != nil {
        log.Fatal(err)
    }
    fmt.Println("Parsed DISTINCT ON successfully!")

    // Parse FILTER clause (SQL:2003 conditional aggregation)
    filterQuery := `
        SELECT
            COUNT(*) FILTER (WHERE status = 'active') AS active_count,
            SUM(amount) FILTER (WHERE type = 'credit') AS total_credits
        FROM transactions
    `
    if err := gosqlx.Validate(filterQuery); err != nil {
        log.Fatal(err)
    }
    fmt.Println("Parsed FILTER clause successfully!")
}
```

### Security Scanning

```go
package main

import (
    "fmt"

    "github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

func main() {
    // Unsafe: user input concatenated into the query
    userInput := "' OR 1=1 --"
    suspiciousSQL := "SELECT * FROM users WHERE id = '" + userInput + "'"

    scanner := security.NewScanner()
    result := scanner.ScanSQL(suspiciousSQL)

    if result.IsClean() {
        fmt.Println("No security findings")
        return
    }
    fmt.Printf("Found %d security findings:\n", result.TotalCount)
    for _, f := range result.Findings {
        fmt.Printf("  [%s] %s: %s\n", f.Severity, f.Pattern, f.Description)
    }
}
```

### Linting SQL

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    sql := "select * from users where name='john'"

    // Run all 30 built-in lint rules (L001-L030)
    result, err := gosqlx.Lint(sql)
    if err != nil {
        log.Fatal(err)
    }

    if len(result.Violations) > 0 {
        fmt.Printf("Found %d violations:\n", len(result.Violations))
        for _, v := range result.Violations {
            fmt.Printf("  [%s] %s at line %d\n", v.Rule, v.Message, v.Location.Line)
        }
    } else {
        fmt.Println("No violations found!")
    }
}
```

### Formatting That Keeps Comments

`gosqlx.Format` keeps comments. A comment inside a statement moves to the line above it, and optimizer hints (`/*+ ... */`) after a statement's first keyword stay in place. Input whose hints cannot be put back faithfully returns an error wrapping `formatter.ErrUnplaceableComment` instead of losing them. See [Format SQL in Go](guides/format-sql-in-go.md).

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
	sql := "-- active users\nselect id, /* primary key */ email from users where active = true; -- first query\nselect count(*) from orders"

	out, err := gosqlx.Format(sql, gosqlx.DefaultFormatOptions())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}
```

Output:

```sql
-- active users
/* primary key */
SELECT id, email
FROM users
WHERE active = true; -- first query
SELECT count(*)
FROM orders
```

### Transforms

The `pkg/transform` package rewrites parsed statements with composable rules. `SetLimit` and `SetOffset` edit an existing SQL Server `TOP` or a `FETCH FIRST/NEXT` clause instead of adding `LIMIT` (a `PERCENT` or `WITH TIES` row limit returns an error), and `AddTableAlias` rewrites the qualifiers that used the table name.

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transform"
)

func main() {
	// SetLimit edits an existing SQL Server TOP instead of adding LIMIT.
	tree, err := transform.ParseSQLWithDialect("SELECT TOP 10 * FROM users", keywords.DialectSQLServer)
	if err != nil {
		log.Fatal(err)
	}
	if err := transform.Apply(tree.Statements[0], transform.SetLimit(5)); err != nil {
		log.Fatal(err)
	}
	fmt.Println(transform.FormatSQLWithDialect(tree.Statements[0], keywords.DialectSQLServer))

	// AddTableAlias also rewrites the qualifiers that use the table name.
	tree, err = transform.ParseSQL("SELECT users.name FROM users WHERE users.id = 1")
	if err != nil {
		log.Fatal(err)
	}
	if err := transform.Apply(tree.Statements[0], transform.AddTableAlias("users", "u")); err != nil {
		log.Fatal(err)
	}
	fmt.Println(transform.FormatSQL(tree.Statements[0]))
}
```

Output:

```text
SELECT TOP 5 * FROM users
SELECT u.name FROM users u WHERE u.id = 1
```

### Fingerprinting

`fingerprint.Normalize` replaces literals with `?`, and `fingerprint.Fingerprint` hashes the normalized text, so queries that differ only in their values share a fingerprint. Identifier quotes are kept: `SELECT "A" FROM "T"` is no longer folded to `SELECT A FROM T`, so fingerprints of queries with quoted identifiers differ from those of earlier releases. Re-compute stored fingerprints after upgrading.

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
)

func main() {
	a, err := fingerprint.Fingerprint(`SELECT "A" FROM "T" WHERE id = 5`)
	if err != nil {
		log.Fatal(err)
	}
	b, err := fingerprint.Fingerprint(`SELECT "A" FROM "T" WHERE id = 42`)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(a == b) // same query shape, different literal

	normalized, err := fingerprint.Normalize(`SELECT "A" FROM "T" WHERE id = 5`)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(normalized)
}
```

Output:

```text
true
SELECT "A" FROM "T" WHERE id = ?
```

Since v1.18.0 the default normal form is built from the token stream (version 2). It upper-cases keywords, drops optional words such as alias `AS`, join `INNER`/`OUTER` and default `ASC`, redacts `LIMIT`/`OFFSET` values, and collapses repeated IN-list elements and `VALUES` rows. Fingerprints carry a `v2:` prefix and are 67 bytes long. `fingerprint.Options{Mode: fingerprint.ModeLegacy}` reproduces v1.17 fingerprints exactly, and `fingerprint.VersionOf` tells the two apart, which helps when stored fingerprints are migrated (see [MIGRATION.md](MIGRATION.md)).

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
)

func main() {
	const q = `SELECT id FROM users AS u WHERE id IN (1, 2, 3) LIMIT 10`
	normalized, err := fingerprint.Normalize(q)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(normalized)

	fp, err := fingerprint.Fingerprint(q)
	if err != nil {
		log.Fatal(err)
	}
	legacy, err := fingerprint.FingerprintWithOptions(q, fingerprint.Options{Mode: fingerprint.ModeLegacy})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(fp[:3], len(fp), fingerprint.VersionOf(fp))
	fmt.Println(len(legacy), fingerprint.VersionOf(legacy))
}
```

Output:

```text
SELECT id FROM users u WHERE id IN (?) LIMIT ?
v2: 67 2
64 1
```

Queries that reach the database through different drivers often differ only in their parameter style (`$1`, `?`, `:id`, `%(id)s`) or in the sign of a number. `fingerprint.ModeFolded` is an opt-in mode that groups them: every bind-parameter style becomes `?`, and a sign written directly before a number is dropped, so `score > -5` and `score > 10` match. A minus on a column (`-a`) and binary subtraction (`a - 1` against `a + 1`) stay distinct, also when the column has a keyword's name (`SELECT offset - 1`). Names that are declared or assigned, such as `DECLARE @a INT`, `SET @a = 1` and the argument names and output arguments in `EXEC p @a = 1, @b = @r OUTPUT`, keep their spelling; only values fold. A variable that is read, including a declared one (`WHERE b = @x`) and a table variable (`FROM @t`), folds like a parameter, since SQL cannot tell the two apart. Its fingerprints carry a `v3:` prefix, so they never collide with stored `v2:` values; the default mode does not fold (its only change in this release is three normal-form round-trip fixes listed in the changelog). Pass a dialect to fold that dialect's spellings: for example, with `snowflake` the stage reference `@my_stage` and the staged-file column `$1` are not parameters and stay as written, and with `postgresql` or `redshift` `@a` is the absolute value of column `a` and stays as written. `gosqlx.Normalize` and `gosqlx.Fingerprint` accept `gosqlx.WithFingerprintFolding()` for the same mode.

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
)

func main() {
	opts := fingerprint.Options{Mode: fingerprint.ModeFolded}
	var fps []string
	for _, q := range []string{
		"SELECT * FROM users WHERE id = $1 AND score > -5",
		"SELECT * FROM users WHERE id = %(id)s AND score > 10",
		"SELECT * FROM users WHERE id = :id AND score > +2.5",
	} {
		normalized, err := fingerprint.NormalizeWithOptions(q, opts)
		if err != nil {
			log.Fatal(err)
		}
		fp, err := fingerprint.FingerprintWithOptions(q, opts)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(normalized)
		fps = append(fps, fp)
	}
	fmt.Println(fps[0] == fps[1] && fps[1] == fps[2], fps[0][:3], fingerprint.VersionOf(fps[0]))
}
```

Output:

```text
SELECT * FROM users WHERE id = ? AND score > ?
SELECT * FROM users WHERE id = ? AND score > ?
SELECT * FROM users WHERE id = ? AND score > ?
true v3: 3
```

### Transpilation

`gosqlx.Transpile` parses SQL in one dialect and writes it for another. Strings and quoted identifiers use the target's escape rules and delimiters, and operators are mapped by meaning: `^` is exponentiation in PostgreSQL but bitwise XOR in MySQL, MariaDB and SQL Server, and PostgreSQL `@` and `|/` become `ABS()` and `SQRT()`. The same engine runs behind `gosqlx transpile` in the [CLI](CLI_GUIDE.md#gosqlx-transpile---convert-sql-between-dialects). SQL that both dialects accept but evaluate differently, such as default NULL ordering, date arithmetic and integer division, is rewritten where the tree proves its meaning (see [Semantic rewrites](CLI_GUIDE.md#semantic-rewrites)); the rest is copied unchanged (see [Semantic differences transpile does not translate](CLI_GUIDE.md#semantic-differences-transpile-does-not-translate)).

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func main() {
	examples := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT `Order Id` FROM t WHERE n = 'it\\'s'", keywords.DialectMySQL, keywords.DialectPostgreSQL},
		{"SELECT 2 ^ 3", keywords.DialectPostgreSQL, keywords.DialectMySQL},
		{"SELECT a ^ b FROM t", keywords.DialectMySQL, keywords.DialectPostgreSQL},
		{"SELECT a ^ b FROM t", keywords.DialectMySQL, keywords.DialectClickHouse},
		{"SELECT @ x, |/ y FROM t", keywords.DialectPostgreSQL, keywords.DialectMySQL},
	}
	for _, e := range examples {
		out, err := gosqlx.Transpile(e.sql, e.from, e.to)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(out)
	}

	// SQL the target cannot express is an error, not a silent change.
	_, err := gosqlx.Transpile("SELECT a ^ b FROM t", keywords.DialectMySQL, keywords.DialectOracle)
	fmt.Println(err)
}
```

Output:

```text
SELECT "Order Id" FROM t WHERE n = 'it''s'
SELECT POWER(2, 3)
SELECT a # b FROM t
SELECT bitXor(a, b) FROM t
SELECT ABS(x), SQRT(y) FROM t
rewrite: the bitwise XOR operator ^ has no equivalent in oracle
```

### More Quick Examples

```go
package main

import (
    "context"
    "errors"
    "fmt"
    "log"
    "time"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    // Validate SQL syntax; the parser builds and releases an AST
    if err := gosqlx.Validate("SELECT * FROM users"); err != nil {
        fmt.Println("Invalid SQL:", err)
    } else {
        fmt.Println("Valid SQL!")
    }

    // Parse multiple queries efficiently (reuses internal resources)
    queries := []string{
        "SELECT * FROM users",
        "SELECT * FROM orders",
        "SELECT * FROM products",
    }
    asts, err := gosqlx.ParseMultiple(queries)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Parsed %d queries\n", len(asts))

    // Parse with timeout for long queries
    sql := "SELECT * FROM large_table"
    tree, err := gosqlx.ParseWithTimeout(sql, 5*time.Second)
    if errors.Is(err, context.DeadlineExceeded) {
        fmt.Println("Query took too long to parse")
    } else if err != nil {
        log.Fatal(err)
    } else {
        fmt.Printf("Parsed %d statement(s)\n", len(tree.Statements))
    }

    // Parse from a byte slice
    tree, err = gosqlx.ParseBytes([]byte("SELECT * FROM users"))
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Parsed %d statement(s)\n", len(tree.Statements))
}
```

> **Note:** The simple API borrows and returns pooled objects for you. Use it unless you need the tokens themselves or control over each stage.
