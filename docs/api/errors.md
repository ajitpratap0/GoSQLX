# errors package

Structured errors with codes, positions and hints.

Import path: `github.com/ajitpratap0/GoSQLX/pkg/errors` ([pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/errors))

Part of the [GoSQLX API reference](../API_REFERENCE.md). For what each code means and how to fix it, see [Error Codes](../ERROR_CODES.md).

## Reading an error

```go
import (
    stderrors "errors"

    "github.com/ajitpratap0/GoSQLX/pkg/errors"
    "github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

err := gosqlx.Validate("SELECT * FORM users")

var sqlErr *errors.Error
if stderrors.As(err, &sqlErr) {
    fmt.Println(sqlErr.Code)
    fmt.Printf("line %d, column %d\n", sqlErr.Location.Line, sqlErr.Location.Column)
    fmt.Println(sqlErr.Message)
    fmt.Println(sqlErr.Hint)
}
```

## Types

### `Error`
```go
type Error struct {
    Code     ErrorCode       // Such as "E2001"
    Message  string
    Location models.Location // Line and column, starting at 1
    Context  *ErrorContext   // The SQL around the error
    Hint     string          // Suggested fix
    HelpURL  string          // Documentation link
    Cause    error           // Wrapped error, if any
}
```

### `ErrorCode`
```go
const (
    // Tokenizer
    ErrCodeUnexpectedChar           ErrorCode = "E1001" // Unexpected character in input
    ErrCodeUnterminatedString       ErrorCode = "E1002" // String literal not closed
    ErrCodeInvalidNumber            ErrorCode = "E1003" // Invalid numeric literal
    ErrCodeInvalidOperator          ErrorCode = "E1004" // Invalid operator sequence
    ErrCodeInvalidIdentifier        ErrorCode = "E1005" // Invalid identifier format
    ErrCodeInputTooLarge            ErrorCode = "E1006" // Input exceeds size limits (DoS protection)
    ErrCodeTokenLimitReached        ErrorCode = "E1007" // Token count exceeds limit (DoS protection)
    ErrCodeTokenizerPanic           ErrorCode = "E1008" // Tokenizer panic recovered
    ErrCodeUnterminatedBlockComment ErrorCode = "E1009" // Block comment not closed

    // Parser
    ErrCodeUnexpectedToken          ErrorCode = "E2001" // Unexpected token encountered
    ErrCodeExpectedToken            ErrorCode = "E2002" // Expected specific token not found
    ErrCodeMissingClause            ErrorCode = "E2003" // Required SQL clause missing
    ErrCodeInvalidSyntax            ErrorCode = "E2004" // General syntax error
    ErrCodeIncompleteStatement      ErrorCode = "E2005" // Statement incomplete
    ErrCodeInvalidExpression        ErrorCode = "E2006" // Invalid expression syntax
    ErrCodeRecursionDepthLimit      ErrorCode = "E2007" // Recursion depth exceeded (DoS protection)
    ErrCodeUnsupportedDataType      ErrorCode = "E2008" // Data type not supported
    ErrCodeUnsupportedConstraint    ErrorCode = "E2009" // Constraint type not supported
    ErrCodeUnsupportedJoin          ErrorCode = "E2010" // JOIN type not supported
    ErrCodeInvalidCTE               ErrorCode = "E2011" // Invalid CTE (WITH clause) syntax
    ErrCodeInvalidSetOperation      ErrorCode = "E2012" // Invalid set operation (UNION/EXCEPT/INTERSECT)

    // Semantic
    ErrCodeUndefinedTable           ErrorCode = "E3001" // Table not defined
    ErrCodeUndefinedColumn          ErrorCode = "E3002" // Column not defined
    ErrCodeTypeMismatch             ErrorCode = "E3003" // Type mismatch in expression
    ErrCodeAmbiguousColumn          ErrorCode = "E3004" // Ambiguous column reference

    // Unsupported features
    ErrCodeUnsupportedFeature       ErrorCode = "E4001" // Feature not yet supported
    ErrCodeUnsupportedDialect       ErrorCode = "E4002" // SQL dialect not supported
)
```

## Functions

### `GetCode(err error) ErrorCode`
Return the code of an error, or an empty string when it is not an `*errors.Error`.

`GetCode`, `IsCode` and `ExtractLocation` do not look inside wrapped errors. The errors of `gosqlx.Parse` and the other `gosqlx` functions are wrapped, so read those with `gosqlx.ErrorCode`, `gosqlx.ErrorHint` and `gosqlx.ErrorLocation`, or with `errors.As` from the standard library.

### `IsCode(err error, code ErrorCode) bool`
Check for one code.

```go
if errors.IsCode(err, errors.ErrCodeUnterminatedString) {
    // A string literal is not closed
}
```

### `ExtractLocation(err error) (models.Location, bool)`
Return the position of an error, for editors and diagnostics.

### `NewError(code ErrorCode, message string, location models.Location) *Error`
Create an error. The help link is filled in.

```go
err := errors.NewError(
    errors.ErrCodeMissingClause,
    "missing FROM clause",
    models.Location{Line: 1, Column: 10},
).WithContext(sql, 1).WithHint("Add FROM and a table name")
```

### `(e *Error) WithContext(sql string, highlightLen int) *Error`
Return a copy that shows the SQL around the error, with `highlightLen` characters marked.

### `(e *Error) WithHint(hint string) *Error`
Return a copy with a suggested fix.

### `(e *Error) WithCause(cause error) *Error`
Return a copy that wraps another error, for `errors.Is` and `errors.As`.

### `(e *Error) Error() string`
Return the full message with code, position, SQL context and hint.
