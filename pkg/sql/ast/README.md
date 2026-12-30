# AST Package

Node types for parsed SQL. Every node implements `Node`; statements implement `Statement` and expressions implement `Expression`. The [AST reference](../../../docs/api/ast.md) and the [Go reference](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/sql/ast) list the types and their fields.

## Traversal

`ast.Inspect` calls a function for each node. Return `false` to skip the node's children.

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func main() {
	tree, err := gosqlx.Parse("SELECT name FROM users WHERE active = true")
	if err != nil {
		log.Fatal(err)
	}

	ast.Inspect(tree, func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok {
			fmt.Println(id.Name)
		}
		return true
	})
}
```

`ast.Walk` does the same with a `Visitor` and stops on the first error it returns.

```go
type functions struct{ names []string }

func (f *functions) Visit(n ast.Node) (ast.Visitor, error) {
	if fn, ok := n.(*ast.FunctionCall); ok {
		f.names = append(f.names, fn.Name)
	}
	return f, nil
}
```

## Pooling

`ast.NewAST` and `ast.ReleaseAST` manage the tree. Release a tree you got from the parser when you are done with it, and keep no node pointers after that.

```go
tree := ast.NewAST()
defer ast.ReleaseAST(tree)
```

## See also

- [Parser package](../parser/README.md)
- [Architecture guide](../../../docs/ARCHITECTURE.md)
