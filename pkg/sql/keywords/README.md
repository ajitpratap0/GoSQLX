# Keywords Package

Keyword tables for the SQL dialects GoSQLX knows: which words are keywords, which are reserved, and their token types.

## Usage

```go
package main

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func main() {
	// The second argument makes matching case-insensitive.
	kw := keywords.New(keywords.DialectPostgreSQL, true)

	fmt.Println(kw.IsKeyword("ilike"))
	fmt.Println(kw.IsReserved("SELECT"))
	fmt.Println(kw.GetTokenType("WHERE"))

	if k, ok := kw.GetKeyword("JOIN"); ok {
		fmt.Println(k.Word, k.Reserved, k.ReservedForTableAlias)
	}
}
```

## Dialects

`SQLDialect` is a string type with one constant per dialect, for example `DialectPostgreSQL`, `DialectMySQL` and `DialectSQLite`. `AllDialects` lists them. `ResolveDialect` turns a name or alias such as `pg` or `mssql` into a constant, and `IsValidDialect` checks a name.

## Custom keywords

`AddKeyword` takes a `Keyword` value and returns an error if the word already exists. Add keywords before you share the instance between goroutines.

```go
kw := keywords.New(keywords.DialectGeneric, true)
err := kw.AddKeyword(keywords.Keyword{Word: "MYWORD", Type: models.TokenTypeKeyword})
```

## See also

- [Go reference](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/sql/keywords)
- [SQL compatibility](../../../docs/SQL_COMPATIBILITY.md)
