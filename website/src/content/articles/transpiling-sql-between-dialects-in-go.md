---
title: "Transpiling SQL between dialects in Go"
description: "How pkg/transpiler converts SQL between dialects: AST rewrite rules, quoting and row limits, which pairs have rules, and what it refuses to translate."
date: 2026-12-06
tags: [go, sql, transpiler, dialects]
---

Moving a schema or a set of queries from MySQL to PostgreSQL is mostly mechanical, and the mechanical parts are where search-and-replace goes wrong. Backticks become double quotes, except inside string literals. `LIMIT 20, 10` becomes `LIMIT 10 OFFSET 20`, with the numbers swapped. `||` is string concatenation in one database and logical OR in another.

GoSQLX handles this in `pkg/transpiler`: parse the SQL in the source dialect, rewrite the tree, and print it for the target dialect. This post covers what the package changes, how its rules are structured, which dialect pairs it supports, and the cases where it returns an error instead of guessing.

## The pipeline

The entry point is `transpiler.Transpile(sql, from, to)`, also exposed as `gosqlx.Transpile`. Internally it does four things in order:

1. `parser.ParseWithDialect(sql, from)` parses with the source dialect's tokenizer and grammar, so MySQL backticks or PostgreSQL `ILIKE` are understood as such.
2. For each statement, it runs a list of `RewriteRule` functions, each of type `func(stmt ast.Statement) error`, that mutate the tree in place. After those it runs the operator, identifier-quoting and string-literal passes.
3. `formatter.FormatASTChecked` renders the tree with `style.Dialect` set to the target, so the formatter chooses target spellings such as `MINUS` versus `EXCEPT`.
4. The tree goes back to the pool with `defer ast.ReleaseAST(tree)`. Rules therefore must not keep references to nodes after they return. See [sync.Pool for AST nodes without races](/blog/sync-pool-ast-nodes-without-races/) for why.

Because the input is parsed, a statement that does not parse fails before any rewriting, with the usual structured parser error wrapped as `parse: ...`.

## What it rewrites

Here is a MySQL `CREATE TABLE` sent to PostgreSQL:

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func main() {
	out, err := gosqlx.Transpile(
		"CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, active TINYINT(1), `Full Name` VARCHAR(80))",
		keywords.DialectMySQL,
		keywords.DialectPostgreSQL,
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}
```

```text
CREATE TABLE users (id SERIAL PRIMARY KEY, active BOOLEAN, "Full Name" VARCHAR(80))
```

Three different mechanisms produced that line. `TINYINT(1)` to `BOOLEAN` is a dialect-specific rule in `pkg/transpiler/rules`, and `AUTO_INCREMENT` to `SERIAL` is one of the rewrites chosen by what the target supports. The backtick-to-double-quote change is a common pass, `requoteIdentifiers`, which picks the delimiter from the target: backticks for MySQL and MariaDB, brackets for SQL Server, double quotes for everything else.

The common passes apply to every cross-dialect pair, not just the ones with named rules:

- **Identifier quoting.** The AST stores names without their delimiters, so the pass only changes the quote style on output.
- **Row limits.** `rowLimitRule` turns `SELECT TOP 5` into a `LIMIT` for most targets, and for SQL Server turns `LIMIT`/`OFFSET` into `TOP` or `OFFSET ... FETCH`. The parser already normalises MySQL's `LIMIT offset, count` into separate limit and offset fields, so the rule registered for that is a documented no-op.
- **NULL ordering.** Where the source and the target sort `NULL`s differently, the output says which order to use, as the second example below shows.
- **Operators.** `ast.RetargetOperators` handles meaning that depends on the dialect. For example, `^` is exponentiation in some dialects and XOR in others.
- **String literals.** `retargetStringLiterals` re-renders escapes and introducers for the target.
- **`||`.** MySQL and MariaDB read it as logical OR; the other dialects read it as concatenation. `pipesRule` picks the rewrite for the pair.

A run over several inputs shows these in action:

```go
package main

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func main() {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT id FROM users ORDER BY id LIMIT 20, 10", keywords.DialectMySQL, keywords.DialectPostgreSQL},
		{"SELECT TOP 5 id FROM users", keywords.DialectSQLServer, keywords.DialectPostgreSQL},
		{"SELECT id FROM users ORDER BY id LIMIT 10 OFFSET 20", keywords.DialectPostgreSQL, keywords.DialectSQLServer},
		{"SELECT * FROM users WHERE name ILIKE '%alice%'", keywords.DialectPostgreSQL, keywords.DialectMySQL},
		{"SELECT first || ' ' || last FROM t", keywords.DialectPostgreSQL, keywords.DialectMySQL},
		{"SELECT * FROM t WHERE a = 1 || b = 2", keywords.DialectMySQL, keywords.DialectPostgreSQL},
		{"SELECT a ^ b FROM t WHERE note = 'it\\'s'", keywords.DialectMySQL, keywords.DialectPostgreSQL},
	}
	for _, c := range cases {
		out, err := gosqlx.Transpile(c.sql, c.from, c.to)
		if err != nil {
			fmt.Println("error:", err)
			continue
		}
		fmt.Println(out)
	}
}
```

```text
SELECT id FROM users ORDER BY id NULLS FIRST LIMIT 10 OFFSET 20
SELECT id FROM users LIMIT 5
SELECT id FROM users ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY
SELECT * FROM users WHERE LOWER(name) LIKE LOWER('%alice%')
SELECT CONCAT(first, ' ', last) FROM t
SELECT * FROM t WHERE a = 1 OR b = 2
SELECT a # b FROM t WHERE note = 'it''s'
```

Some details are worth noticing. MySQL sorts `NULL`s first in ascending order and PostgreSQL sorts them last, so the first output adds `NULLS FIRST`. SQL Server has no `NULLS LAST`, so the third output keeps PostgreSQL's order with a `CASE` key. SQL Server only accepts `OFFSET` together with `ORDER BY`, and the rewrite keeps the query's own `ORDER BY` in place. And in the last line, MySQL's `^` is bitwise XOR, so the PostgreSQL output is `#`, not `^`, which PostgreSQL would read as exponentiation. The `||` rule maps to `CONCAT` because, per the rule's documentation, `CONCAT` yields NULL when any argument is NULL, as `||` does.

## How rules are structured

A rule is a plain function over a statement. The registry in `pkg/transpiler/dialect_rules.go` is a map keyed by a `(from, to)` pair, filled in by `init`:

```go
register(keywords.DialectPostgreSQL, keywords.DialectMySQL,
	rules.PgSerialToAutoIncrement,
	rules.PgDoubleQuoteToBacktick,
)
```

`buildRules` returns the registered rules for the pair, appends the row-limit rule for the target, and appends the `||` rule if the source contains one. If `from == to`, it returns nothing: the SQL is only parsed and reformatted. The rules are built once per dialect pair and cached, which is safe because the slices are never mutated.

Rules come in two shapes. Simple ones type-assert the statement and edit fields, like `PgSerialToAutoIncrement`, which changes a column's `Type` and appends an `AutoIncrement` constraint. Others walk the tree. `ILikeToLower`, which is chosen for targets without `ILIKE`, finds `ILIKE` expressions anywhere in the tree and wraps both sides in `LOWER()`. Three registered rules, `MySQLBacktickToDoubleQuote`, `MySQLLimitCommaToOffset` and `PgDoubleQuoteToBacktick`, are intentionally empty. They document that the work happens in the parser, the AST and the formatter.

`RulesFor` and the `rules` package are exported, so you can run one rule yourself:

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

func main() {
	fmt.Println("mysql->postgres rules:", len(transpiler.RulesFor(keywords.DialectMySQL, keywords.DialectPostgreSQL)))
	fmt.Println("mysql->mysql rules:", len(transpiler.RulesFor(keywords.DialectMySQL, keywords.DialectMySQL)))

	tree, err := parser.ParseWithDialect("CREATE TABLE t (id SERIAL PRIMARY KEY)", keywords.DialectPostgreSQL)
	if err != nil {
		log.Fatal(err)
	}
	defer ast.ReleaseAST(tree)

	for _, stmt := range tree.Statements {
		if err := rules.PgSerialToAutoIncrement(stmt); err != nil {
			log.Fatal(err)
		}
	}
	style := ast.CompactStyle()
	style.Dialect = string(keywords.DialectMySQL)
	out, err := formatter.FormatASTChecked(tree, style)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}
```

```text
mysql->postgres rules: 5
mysql->mysql rules: 0
CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT)
```

The five rules for MySQL to PostgreSQL are the three registered ones, the row-limit rule and the `||` rule. The last line shows the formatter placing `AUTO_INCREMENT` after the other constraint, which is valid MySQL, not a byte-for-byte copy of the input.

## Which pairs are supported

Every pair of the eight dialects accepted by the CLI (MySQL, PostgreSQL, SQLite, SQL Server, Oracle, Snowflake, ClickHouse, MariaDB) goes through the common passes above. Only three directions have their own rule sets: MySQL to PostgreSQL, PostgreSQL to MySQL, and PostgreSQL to SQLite. The last one rewrites `SERIAL` to `INTEGER` so that `INTEGER PRIMARY KEY` becomes SQLite's rowid alias, and rewrites array types such as `TEXT[]` to `TEXT`, with the expectation that you store JSON there.

So a PostgreSQL-to-Oracle conversion will fix quoting, literals and row limits, but nothing converts `SERIAL` for you. The `gosqlx transpile` help text says this plainly: dialect-specific rewrites cover a subset of SQL features, and other syntax is parsed and reformatted.

## What it refuses to translate

From v1.21.0 (not yet released when this was updated), `Transpile` also refuses many statements that the target engine rejects, which earlier releases copied into the output. The [upgrade guide](/docs/migration/) is the place to check before you upgrade.

The rule of thumb in the code is to return an error when the target has no equivalent with the same meaning. Each failure is wrapped as `rewrite: ...`, and the output is empty. Real results from the same API:

```text
SELECT TOP 10 PERCENT id FROM users   (sqlserver -> postgresql)
error: rewrite: TOP PERCENT or WITH TIES cannot be transpiled to postgresql

SELECT id FROM t ORDER BY id FETCH FIRST 3 ROWS WITH TIES   (postgresql -> mysql)
error: rewrite: WITH TIES cannot be transpiled to mysql

SELECT 1
GO   (sqlserver -> postgresql, GO on its own line)
error: rewrite: SQL Server GO batch scopes are not supported in postgresql
```

The same policy covers `TOP` in DML (`DELETE TOP (5) ...`), a non-integer `TOP` count such as `TOP (@n)`, and string literals holding a NUL character, which PostgreSQL cannot spell in a plain literal. A silent downgrade from `WITH TIES` to `ONLY` would return different rows, so the transpiler stops. PostgreSQL and Oracle targets do get `WITH TIES` as `FETCH FIRST ... WITH TIES`.

The package does not check that your tables, functions or types exist in the target, and it does not translate function libraries wholesale. SQL that both dialects accept but evaluate differently is rewritten where the tree proves its meaning, such as default NULL ordering, date arithmetic and integer division ([Semantic rewrites](/docs/cli-guide/#semantic-rewrites)); differences it cannot detect, such as collation behaviour, are listed under [Semantic differences transpile does not translate](/docs/cli-guide/#semantic-differences-transpile-does-not-translate). Treat output as a starting point for review, and test it against the real target database.

## Using the CLI

The same engine backs `gosqlx transpile`, which takes SQL as an argument or on stdin. The flags are `--from` (default `mysql`) and `--to` (default `postgres`), and aliases such as `postgres`, `pg` and `mssql` are accepted:

```bash
gosqlx transpile --from mysql --to postgres "SELECT \`Order Id\` FROM t WHERE n = 'it\\'s'"
echo "SELECT * FROM users WHERE name ILIKE '%alice%'" | gosqlx transpile --from postgres --to mysql
gosqlx transpile --from pg --to mysql "SELECT 2 ^ 3"
gosqlx transpile --from foo --to mysql "SELECT 1"
```

```text
SELECT "Order Id" FROM t WHERE n = 'it''s'
SELECT * FROM users WHERE LOWER(name) LIKE LOWER('%alice%')
SELECT POWER(2, 3)
Error: --from: unknown SQL dialect "foo"; valid dialects: generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake, bigquery, redshift, clickhouse (aliases: ansi, bq, ch, mssql, pg, pl/sql, plsql, postgres, sql-server, sql_server, sqlite3, standard, tsql)
```

The last command exits with status 1, so a shell script can stop on an unsupported dialect or an untranslatable construct. The CLI reference is in the [CLI guide](/docs/cli-guide/).

## Why it works on the AST

A regex pass cannot tell a backtick in an identifier from one in a string, or know that `LIMIT 20, 10` has a different argument order. Working on the tree makes each of these a local edit to a node, and the formatter, not the rule, is responsible for the output spelling. The cost is that the SQL has to parse in the source dialect, and the output is the formatter's canonical form, so whitespace and comments are not preserved.

For how the parser produces the tree these rules edit, see [Inside a zero-copy SQL tokenizer in Go](/blog/zero-copy-sql-tokenizer-in-go/), and for the package source, [pkg/transpiler on GitHub](https://github.com/ajitpratap0/GoSQLX/tree/main/pkg/transpiler).
