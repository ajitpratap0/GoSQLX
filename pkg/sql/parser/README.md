# SQL Parser Package

A recursive descent parser that turns tokens from `pkg/sql/tokenizer` into an AST from `pkg/sql/ast`. Most callers should use [`pkg/gosqlx`](../../gosqlx/README.md), which does both steps and manages the pools.

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func main() {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := tkz.Tokenize([]byte("SELECT id FROM users"))
	if err != nil {
		log.Fatal(err)
	}

	p := parser.GetParser()
	defer parser.PutParser(p)

	tree, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		log.Fatal(err)
	}
	defer ast.ReleaseAST(tree)

	fmt.Println(len(tree.Statements))
}
```

Other entry points:

- `ParseFromModelTokensWithPositions` keeps source positions.
- `ParseContextFromModelTokens` stops when the context is cancelled.
- `ParseWithRecoveryFromModelTokens` returns the statements it could parse and all errors.
- `ParseWithDialect` and `ParseBytesWithDialect` take SQL text and a `keywords.SQLDialect`.

## Limits

Nesting is limited to `MaxRecursionDepth` (100) levels.

## See also

- [Go reference](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/sql/parser)
- [SQL compatibility](../../../docs/SQL_COMPATIBILITY.md)
- [Benchmarks](https://gosqlx.dev/benchmarks/)
