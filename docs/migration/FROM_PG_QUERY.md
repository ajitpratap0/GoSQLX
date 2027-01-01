# Migrating from pg_query to GoSQLX

This guide is for Go programs that use [pg_query_go](https://github.com/pganalyze/pg_query_go) and want to move to GoSQLX. It shows which functions replace each other, what behaves differently, and when to stay with pg_query.

**See also:** [GoSQLX vs pg_query_go: when to pick each, with reproducible numbers](https://gosqlx.dev/compare/pg-query-go/)

## Should You Migrate?

pg_query contains the parser of the PostgreSQL server itself, compiled from C. GoSQLX is a separate parser written in Go.

**Move to GoSQLX if:**

- You want to build without cgo, for example to cross-compile or to target WebAssembly.
- You also parse MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake or ClickHouse.
- You want formatting, linting, security scanning, query rewriting or an editor server from the same library.

**Stay with pg_query if:**

- You need exactly the grammar of the PostgreSQL server, including rare syntax.
- You need PL/pgSQL's own parse tree (`pg_query.ParsePlPgSqlToJSON`). GoSQLX parses PL/pgSQL bodies since v1.21.0, into its own node types.
- You share parse trees or fingerprints with other tools built on libpg_query, such as pganalyze.

## Function Mapping

| pg_query_go | GoSQLX |
|-------------|--------|
| `pg_query.Parse(sql)` | `gosqlx.ParseTree(ctx, sql, gosqlx.WithDialect("postgresql"))` |
| `pg_query.Normalize(sql)` | `gosqlx.Normalize(sql)` |
| `pg_query.Fingerprint(sql)` | `gosqlx.Fingerprint(sql)` |
| `pg_query.Deparse(tree)` | `tree.SQL()`, or `tree.Format()` for readable layout |
| `pg_query.SplitWithParser(sql, trim)` | `gosqlx.SplitStatements(sql, "postgresql")` |
| Walking the tree by hand for tables or columns | `tree.Tables()`, `tree.Columns()`, `tree.Functions()` |

## Parse and Inspect a Query

With pg_query_go, you read tables and columns from nested protobuf nodes:

```go
package main

import (
    "fmt"
    "log"

    pg_query "github.com/pganalyze/pg_query_go/v6"
)

func main() {
    result, err := pg_query.Parse("SELECT id, email FROM users WHERE active")
    if err != nil {
        log.Fatal(err)
    }
    for _, stmt := range result.Stmts {
        for _, from := range stmt.Stmt.GetSelectStmt().GetFromClause() {
            fmt.Println(from.GetRangeVar().GetRelname())
        }
    }
}
```

GoSQLX has helpers for this:

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    tree, err := gosqlx.ParseTree(context.Background(),
        "SELECT id, email FROM users WHERE active",
        gosqlx.WithDialect("postgresql"))
    if err != nil {
        log.Fatal(err)
    }
    defer tree.Release()

    fmt.Println(tree.Tables())
    fmt.Println(tree.Columns())
}
```

To look at other parts of the tree, use `tree.Walk`, or `ast.Inspect` with the [AST node types](../api/ast.md).

## Normalize and Fingerprint

Both libraries can group queries that differ only in their values:

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    for _, sql := range []string{
        "SELECT * FROM users WHERE id = 1",
        "select * from users where id = 2",
    } {
        normalized, err := gosqlx.Normalize(sql)
        if err != nil {
            log.Fatal(err)
        }
        fingerprint, err := gosqlx.Fingerprint(sql)
        if err != nil {
            log.Fatal(err)
        }
        fmt.Println(normalized, fingerprint)
    }
}
```

There are two differences to plan for:

- The normalized text uses `?` where pg_query uses `$1`, `$2` and so on.
- The fingerprints are not compatible. If you store fingerprints, compute them again.

## Parse Other Dialects

pg_query accepts PostgreSQL only. In GoSQLX, the dialect is an option:

```go
package main

import (
    "context"
    "fmt"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    queries := map[string]string{
        "postgresql": `SELECT data->>'name' FROM users WHERE tags @> ARRAY['admin']`,
        "mysql":      "SELECT `name` FROM users LIMIT 10, 20",
        "sqlserver":  "SELECT TOP 10 [name] FROM users",
        "oracle":     "SELECT name FROM users WHERE ROWNUM <= 10",
    }
    for dialect, sql := range queries {
        tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(dialect))
        if err != nil {
            fmt.Printf("%s: %v\n", dialect, err)
            continue
        }
        fmt.Printf("%s: %v\n", dialect, tree.Tables())
        tree.Release()
    }
}
```

`gosqlx.Transpile` rewrites a query from one dialect for another. See the [transpile example](../FEATURE_TOUR.md).

## Handle Errors

pg_query returns PostgreSQL's message and a cursor position. GoSQLX returns an error code and a line and column:

```go
package main

import (
    "fmt"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
    err := gosqlx.Validate("SELECT * FROM users WHERE")
    if err == nil {
        return
    }
    fmt.Println(gosqlx.ErrorCode(err), gosqlx.ErrorHint(err))
    if loc := gosqlx.ErrorLocation(err); loc != nil {
        fmt.Printf("line %d, column %d\n", loc.Line, loc.Column)
    }
}
```

The [error code reference](../ERROR_CODES.md) lists every code.

## Performance

In the project's benchmark, GoSQLX parsed each of the test queries faster than pg_query_go. The [comparison page](https://gosqlx.dev/compare/pg-query-go/) shows the numbers for each query, with the hardware, versions and steps to run the benchmark yourself. Measure with your own queries before you decide.

## Migration Checklist

- [ ] Parse a sample of your production queries with GoSQLX and collect the ones it rejects. [SQL Compatibility](../SQL_COMPATIBILITY.md) lists what is supported.
- [ ] Replace tree navigation with `Tables`, `Columns`, `Functions` or `ast.Inspect`.
- [ ] Recompute stored fingerprints.
- [ ] Change code that expects `$1` placeholders in normalized queries.
- [ ] Remove the C toolchain from your build and set `CGO_ENABLED=0`.
- [ ] Run both parsers side by side for a while and compare the results.

If GoSQLX rejects valid PostgreSQL, please [open an issue](https://github.com/ajitpratap0/GoSQLX/issues) with the query.
