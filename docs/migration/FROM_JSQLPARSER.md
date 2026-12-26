# Migrating from JSQLParser to GoSQLX

This guide is for teams that move a service from Java with [JSqlParser](https://github.com/JSQLParser/JSqlParser) to Go with GoSQLX. It maps the main classes and shows the common tasks in Go.

**See also:** [How GoSQLX compares with other parsers](https://gosqlx.dev/compare/)

## Should You Migrate?

**Move to GoSQLX if:**

- The service that parses SQL is written in Go, or is being rewritten in Go.
- You want formatting, linting, security scanning or dialect translation from the same library.

### You Should Stay with JSQLParser If

- Your application runs on the JVM. GoSQLX is a Go library and has no Java binding.
- You use JSqlParser through a framework that depends on it.
- You build queries from scratch with its fluent API. GoSQLX changes parsed queries, but it is not a query builder.

If only one part of a Java system needs GoSQLX, you can call the `gosqlx` command and read its JSON output, or use the [MCP server](../MCP_GUIDE.md).

## Class and Method Mapping

| JSqlParser | GoSQLX |
|------------|--------|
| `CCJSqlParserUtil.parse(sql)` | `gosqlx.ParseTree(ctx, sql)` |
| `CCJSqlParserUtil.parseStatements(sql)` | `gosqlx.ParseTree(ctx, sql)`, which accepts several statements |
| `TablesNamesFinder` | `tree.Tables()` |
| `statement.toString()` | `tree.SQL()`, or `tree.Format()` for readable layout |
| Visitor adapters | `ast.Inspect`, or the `ast.Visitor` interface |
| `JSQLParserException` | `error`, with a code and a location |

| JSqlParser class | GoSQLX type |
|------------------|-------------|
| `PlainSelect` | `*ast.SelectStatement` |
| `SetOperationList` | `*ast.SetOperation` |
| `Insert`, `Update`, `Delete` | `*ast.InsertStatement`, `*ast.UpdateStatement`, `*ast.DeleteStatement` |
| `Merge` | `*ast.MergeStatement` |
| `Column` | `*ast.Identifier` |
| `Function` | `*ast.FunctionCall` |
| `EqualsTo`, `AndExpression` and other operators | `*ast.BinaryExpression` with an `Operator` field |
| `LongValue`, `StringValue` | `*ast.LiteralValue` |

The [AST reference](../api/ast.md) lists every node type.

## Parse and Find Tables

In Java:

```java
Statement statement = CCJSqlParserUtil.parse(
    "SELECT u.name FROM users u JOIN orders o ON o.user_id = u.id");
Set<String> tables = TablesNamesFinder.findTables(statement.toString());
```

In Go:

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
        "SELECT u.name FROM users u JOIN orders o ON o.user_id = u.id")
    if err != nil {
        log.Fatal(err)
    }
    defer tree.Release()

    fmt.Println(tree.Tables())
}
```

GoSQLX reuses memory between parses. `Release` gives the tree back, so do not use the tree after that call. Set the SQL dialect with `gosqlx.WithDialect("oracle")`.

## Walk the Tree

Where Java code extends a visitor adapter, Go code passes a function to `ast.Inspect`:

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func main() {
    tree, err := gosqlx.Parse("SELECT UPPER(name) FROM users WHERE age > 18 AND city = 'Oslo'")
    if err != nil {
        log.Fatal(err)
    }

    ast.Inspect(tree, func(node ast.Node) bool {
        switch n := node.(type) {
        case *ast.FunctionCall:
            fmt.Println("function:", n.Name)
        case *ast.BinaryExpression:
            fmt.Println("operator:", n.Operator)
        }
        return true // visit the children too
    })
}
```

Return `false` to skip the children of a node.

## Change a Query

JSqlParser code often sets fields on `PlainSelect` and then calls `toString()`. In GoSQLX, use the `transform` package:

```go
package main

import (
    "fmt"
    "log"

    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
    "github.com/ajitpratap0/GoSQLX/pkg/transform"
)

func main() {
    tree, err := gosqlx.Parse("SELECT id, name FROM users WHERE active = true")
    if err != nil {
        log.Fatal(err)
    }

    err = transform.Apply(tree.Statements[0],
        transform.AddWhereFromSQL("tenant_id = 42"),
        transform.SetLimit(100),
    )
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(tree.SQL())
}
```

Do not pass user input to the functions whose names end in `FromSQL`. They parse the text as SQL.

## Parse Many Queries

A `Tree` and the parser functions need no thread pool. For a list of queries, use `gosqlx.ParseMultiple`, or start goroutines and call `gosqlx.ParseTree` in each. The functions are safe for concurrent use. A single tree is not, so do not share one between goroutines that change it.

## Limits to Know

- PL/SQL and other procedural code is checked less deeply than queries. [SQL Compatibility](../SQL_COMPATIBILITY.md) lists what is supported for each dialect.
- `tree.SQL()` writes the query again from the tree, so spacing and comments of the original are not kept. `gosqlx.ParseTree` with `gosqlx.WithComments()` and then `tree.Format()` keeps comments.

## Performance

There is no published benchmark of GoSQLX against JSqlParser. The [benchmarks page](https://gosqlx.dev/benchmarks/) has measured figures for GoSQLX alone and against other Go parsers.

## Migration Checklist

- [ ] Collect the queries your Java service handles and run `gosqlx validate` on them with the right `--dialect`.
- [ ] List the visitors you wrote, and check whether `Tables`, `Columns` or `Functions` already do the job.
- [ ] Port the rest with `ast.Inspect`.
- [ ] Compare the results of both services on the same queries before you switch.

If GoSQLX rejects a valid query, please [open an issue](https://github.com/ajitpratap0/GoSQLX/issues) with the query and the dialect.
