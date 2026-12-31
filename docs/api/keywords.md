# keywords package

SQL keyword tables and dialect identifiers.

Import path: `github.com/ajitpratap0/GoSQLX/pkg/sql/keywords` ([pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/sql/keywords))

Part of the [GoSQLX API reference](../API_REFERENCE.md).

## Dialects

### `SQLDialect`
The dialect type that `gosqlx.ParseWithDialect` and the tokenizer take.

```go
const (
    DialectGeneric    SQLDialect = "generic"
    DialectPostgreSQL SQLDialect = "postgresql"
    DialectMySQL      SQLDialect = "mysql"
    DialectMariaDB    SQLDialect = "mariadb"
    DialectSQLServer  SQLDialect = "sqlserver"
    DialectOracle     SQLDialect = "oracle"
    DialectSQLite     SQLDialect = "sqlite"
    DialectSnowflake  SQLDialect = "snowflake"
    DialectBigQuery   SQLDialect = "bigquery"
    DialectRedshift   SQLDialect = "redshift"
    DialectClickHouse SQLDialect = "clickhouse"
    DialectDuckDB     SQLDialect = "duckdb"
)
```

### `ResolveDialect(name string) (SQLDialect, error)`
Turn a name or alias (`postgres`, `mssql`, `ch`) into a dialect, ignoring case. An empty name returns an empty dialect, which means the default. An unknown name returns a `*UnknownDialectError`.

```go
dialect, err := keywords.ResolveDialect("MSSQL")
if err != nil {
    log.Fatal(err)
}
fmt.Println(dialect) // sqlserver
```

### `DetectDialect(sql string) SQLDialect`
Guess the dialect of a query from its keywords and quoting. Returns `DialectGeneric` when nothing points to one dialect.

```go
keywords.DetectDialect("SELECT DISTINCT ON (dept) * FROM emp") // DialectPostgreSQL
```

### `DialectNames() []string`
The names users can choose, for help text and error messages.

### `DialectAliases() []string`
The accepted alternative names, sorted.

### `AllDialects() []SQLDialect`
Every supported dialect as an `SQLDialect`.

### `IsValidDialect(name string) bool`
Check a dialect name. An empty string counts as valid and means the default dialect.

## Keyword tables

### `New(dialect SQLDialect, ignoreCase bool) *Keywords`
Build the keyword table of a dialect.

```go
kw := keywords.New(keywords.DialectPostgreSQL, true)

kw.IsKeyword("LATERAL") // true
kw.IsReserved("SELECT") // true
```

### `(k *Keywords) IsKeyword(s string) bool`
Check whether a word is a keyword in this dialect.

### `(k *Keywords) IsReserved(s string) bool`
Check whether a word is reserved, so that it cannot be used as an unquoted identifier.

### `(k *Keywords) IsCompoundKeyword(s string) bool`
Check whether a phrase such as `GROUP BY` is a compound keyword.

### `(k *Keywords) GetKeyword(word string) (Keyword, bool)`
Look up a keyword and its properties.

### `Keyword`
```go
type Keyword struct {
    Word                  string
    Type                  models.TokenType
    Reserved              bool // Cannot be used as an identifier
    ReservedForTableAlias bool // Cannot be used as a table alias
}
```

### `DialectKeywords(dialect SQLDialect) []Keyword`
The keywords a dialect adds to the base table. Returns nil for `DialectGeneric`.
