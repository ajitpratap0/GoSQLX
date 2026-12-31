# ast package

Statement and expression node types, object pools and the visitor pattern.

Import path: `github.com/ajitpratap0/GoSQLX/pkg/sql/ast` ([pkg.go.dev](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/sql/ast))

Part of the [GoSQLX API reference](../API_REFERENCE.md).

## Core Interfaces

### Interface: `Node`
Base interface for all AST nodes.

```go
type Node interface {
    TokenLiteral() string
    Children() []Node
}
```

### Interface: `Statement`
Executable SQL statements.

```go
type Statement interface {
    Node
    statementNode()
}
```

### Interface: `Expression`
SQL expressions (values, conditions, computations).

```go
type Expression interface {
    Node
    expressionNode()
}
```

## AST

`AST` is the root container returned by the parser. Return pooled trees with `ast.ReleaseAST` when finished.

```go
type AST struct {
    UnicodeIdentifiers    map[int][]UnicodeIdentifierSpelling
    Statements            []Statement
    Comments              []models.Comment
    StatementStarts       []models.Location
    StatementEnds         []models.Location
    ExecuteSlash          []bool
    ExecuteSlashPositions []models.Location
}
```

Since v1.17.0, the container carries source metadata for script formatting:

| Field | Contents and producer |
|---|---|
| `StatementStarts` | The parser records the first token location for each entry of `Statements`, including the `GO` keyword of a `BatchSeparator`. Locations are zero when parsing tokens without positions. |
| `StatementEnds` | The parser records each statement's last token end, including an optional semicolon and excluding Oracle SQL*Plus execute lines. |
| `ExecuteSlash` | The Oracle parser marks statements followed by a SQL*Plus `/` execute line. When present, this slice is parallel to `Statements`; execute lines do not add statements. |
| `ExecuteSlashPositions` | The Oracle parser records the execute line locations, parallel to `ExecuteSlash`; nil when no execute commands occur. |
| `UnicodeIdentifiers` | The parser records original PostgreSQL `U&` identifier spellings by statement index, plus ordinary name occurrences needed to distinguish equal decoded names. Nil unless Unicode identifiers occur. Semantic name fields on nodes remain decoded. |

Treat starts and ends as absent unless their lengths equal `len(tree.Statements)`; hand-built trees may omit them. `UnicodeIdentifierSpelling` has `Name string`, `Spelling string` (empty for ordinary names) and `Quoted bool` (whether rendering retains double quotes).

`Statements` also contains `*ast.BatchSeparator` for T-SQL `GO`. Skip these nodes when counting or processing executable SQL statements; see [BatchSeparator](#batchseparator).

## DML Statement Types

### `SelectStatement`
```go
type SelectStatement struct {
    With              *WithClause         // CTE support
    Distinct          bool                // DISTINCT keyword
    DistinctOnColumns []Expression        // PostgreSQL DISTINCT ON
    Top               *TopClause          // SQL Server TOP N [PERCENT]
    Columns           []Expression
    From              []TableReference
    Joins             []JoinClause
    Where             Expression
    GroupBy           []Expression        // Supports ROLLUP, CUBE, GROUPING SETS
    Having            Expression
    Windows           []WindowSpec        // Window function specifications
    OrderBy           []OrderByExpression // Supports NULLS FIRST/LAST
    Limit             *int
    Offset            *int
    Fetch             *FetchClause        // SQL-99 FETCH FIRST/NEXT
    Extras            *SelectExtras       // Rarer dialect clauses; nil when absent
    // ... dialect clauses such as ArrayJoin, Sample, Qualify, For, Settings
}
```

**PostgreSQL-Specific Features:**
- `DistinctOnColumns` - SELECT DISTINCT ON (column1, column2)

`Extras` is described under [Dialect extension fields](#dialect-extension-fields).

**Example:**
```go
// PostgreSQL DISTINCT ON
sql := "SELECT DISTINCT ON (dept_id) dept_id, name, salary FROM employees ORDER BY dept_id, salary DESC"
ast, _ := gosqlx.Parse(sql)
if stmt, ok := ast.Statements[0].(*ast.SelectStatement); ok {
    fmt.Printf("DISTINCT ON columns: %d\n", len(stmt.DistinctOnColumns))
}
```

### `InsertStatement`
```go
type InsertStatement struct {
    With       *WithClause      // CTE support
    TableName  string
    Columns    []Expression
    Values     []Expression     // Supports function calls (NOW(), UUID(), etc.)
    Query      *SelectStatement // INSERT INTO ... SELECT
    Returning  []Expression     // PostgreSQL RETURNING clause
    OnConflict *OnConflict      // Upsert support
}
```

**Enhancements:**
- `Returning` - PostgreSQL RETURNING clause for INSERT
- Expression-based VALUES (function calls, arithmetic)

**Example:**
```go
// INSERT with RETURNING
sql := "INSERT INTO users (name, email) VALUES ('John', 'john@example.com') RETURNING id, created_at"
ast, _ := gosqlx.Parse(sql)
if stmt, ok := ast.Statements[0].(*ast.InsertStatement); ok {
    fmt.Printf("RETURNING %d columns\n", len(stmt.Returning))
}
```

### `UpdateStatement`
```go
type UpdateStatement struct {
    With        *WithClause        // CTE support
    TableName   string
    Alias       string
    Assignments []UpdateExpression // SET column = value pairs
    From        []TableReference   // PostgreSQL UPDATE ... FROM
    Where       Expression
    Returning   []Expression       // PostgreSQL RETURNING clause
    Extras      *DMLTargetFields   // Joins, ORDER BY, LIMIT, TOP, OUTPUT and other dialect clauses; nil when unused
}
```

**Enhancements:**
- `Returning` - PostgreSQL RETURNING clause for UPDATE

### `DeleteStatement`
```go
type DeleteStatement struct {
    With      *WithClause      // CTE support
    TableName string
    Using     []TableReference // PostgreSQL DELETE ... USING
    Where     Expression
    Returning []Expression     // PostgreSQL RETURNING clause
}
```

**Enhancements:**
- `Returning` - PostgreSQL RETURNING clause for DELETE

### `MergeStatement`
```go
type MergeStatement struct {
    TargetTable TableReference
    TargetAlias string
    SourceTable TableReference
    SourceAlias string
    OnCondition Expression
    WhenClauses []*MergeWhenClause
}
```

**Example:**
```go
sql := `MERGE INTO target_table t USING source_table s ON t.id = s.id
        WHEN MATCHED THEN UPDATE SET t.name = s.name
        WHEN NOT MATCHED THEN INSERT (id, name) VALUES (s.id, s.name)`
ast, _ := gosqlx.Parse(sql)
```

### `TruncateStatement`
```go
type TruncateStatement struct {
    Tables           []string // Table names to truncate
    RestartIdentity  bool     // RESTART IDENTITY (PostgreSQL)
    ContinueIdentity bool     // CONTINUE IDENTITY (PostgreSQL)
    CascadeType      string   // "CASCADE", "RESTRICT" or empty
    IfExists         bool     // TRUNCATE TABLE IF EXISTS (ClickHouse)
}
```

**Example:**
```go
// TRUNCATE with CASCADE
sql := "TRUNCATE TABLE logs, events RESTART IDENTITY CASCADE"
ast, _ := gosqlx.Parse(sql)
if stmt, ok := ast.Statements[0].(*ast.TruncateStatement); ok {
    fmt.Printf("Truncating %d tables with %s\n", len(stmt.Tables), stmt.CascadeType)
}
```

## DDL Statement Types

### `CreateTableStatement`
```go
type CreateTableStatement struct {
    IfNotExists bool
    Temporary   bool
    Name        string
    Columns     []ColumnDef       // Column definitions with constraints
    Constraints []TableConstraint // Table-level constraints
    PartitionBy *PartitionBy
    Options     []TableOption
}
```

**Enhancements:**
- Full column constraint support (PRIMARY KEY, FOREIGN KEY, UNIQUE, CHECK, NOT NULL, DEFAULT)
- Parameterized types (VARCHAR(100), DECIMAL(10,2))
- Referential actions (ON DELETE/UPDATE CASCADE, SET NULL, SET DEFAULT)

### `CreateIndexStatement`
```go
type CreateIndexStatement struct {
    Unique      bool
    IfNotExists bool
    Name        string
    Table       string
    Columns     []IndexColumn
    Using       string     // Index method, such as btree or gin
    Where       Expression // Partial index condition
}
```

### `CreateViewStatement`
```go
type CreateViewStatement struct {
    OrReplace   bool
    Temporary   bool
    IfNotExists bool
    Name        string
    Columns     []string
    Query       Statement // SELECT or set operation
    WithOption  string    // WITH CHECK OPTION and its variants
}
```

### `CreateMaterializedViewStatement`
```go
type CreateMaterializedViewStatement struct {
    Name     string
    Columns  []string
    Query    *SelectStatement
    WithData bool // WITH DATA / WITH NO DATA (PostgreSQL)
}
```

**Example:**
```go
sql := "CREATE MATERIALIZED VIEW sales_summary AS SELECT region, SUM(amount) FROM sales GROUP BY region"
ast, _ := gosqlx.Parse(sql)
```

### `RefreshMaterializedViewStatement`
```go
type RefreshMaterializedViewStatement struct {
    Name         string
    Concurrently bool // CONCURRENTLY option (PostgreSQL)
}
```

### `AlterStatement`
```go
type AlterStatement struct {
    Type       AlterType        // Kind of object, such as AlterTypeTable
    Name       string           // Object being altered
    Operation  AlterOperation   // First action
    Operations []AlterOperation // Every comma-separated action, in source order
    IfExists   bool
    Only       bool             // ALTER TABLE ONLY (PostgreSQL)
}
```

The parser returns an `*ast.AlterStatement` for `ALTER TABLE` too. `AlterTableStatement` is kept only for code that builds one by hand; a type assertion to it never succeeds on a parsed tree.

### `DropStatement`
```go
type DropStatement struct {
    ObjectType  string   // TABLE, INDEX, VIEW, MATERIALIZED VIEW, etc.
    IfExists    bool
    Names       []string // One or more objects
    CascadeType string   // "CASCADE", "RESTRICT" or empty
}
```

## Utility Statements

### `ExplainStatement`
`EXPLAIN`, `DESCRIBE` or `DESC` applied to a statement, such as `EXPLAIN ANALYZE SELECT ...`, `EXPLAIN (FORMAT JSON) ...` or SQLite `EXPLAIN QUERY PLAN ...`. `DESCRIBE` of a table name is still a `DescribeStatement`.

```go
type ExplainStatement struct {
    Keyword   string    // EXPLAIN, DESCRIBE or DESC, upper-cased
    Options   string    // text between the keyword and the statement, e.g. "ANALYZE VERBOSE"
    Statement Statement // the explained statement
}
```

`EXPLAIN SELECT 1` parses into an `*ast.ExplainStatement` whose `Statement` is the `*ast.SelectStatement`, and `SQL()` writes it back as `EXPLAIN SELECT 1`. Before v1.17.0, it became a `DescribeStatement`, so code that matched `EXPLAIN` through `*ast.DescribeStatement` must handle `*ast.ExplainStatement` instead. `Children()` returns the explained statement, so `ast.Inspect` and `ast.Walk` reach it.

```go
tree, _ := gosqlx.ParseWithDialect("EXPLAIN SELECT 1", keywords.DialectPostgreSQL)
if e, ok := tree.Statements[0].(*ast.ExplainStatement); ok {
    fmt.Printf("%s %T\n", e.Keyword, e.Statement) // EXPLAIN *ast.SelectStatement
}
```

### `BatchSeparator`
A SQL Server `GO` line. It sits in `AST.Statements` between the statements of a T-SQL script.

```go
type BatchSeparator struct {
    RepeatCount int             // n in "GO n"; 0 when no count was written
    Pos         models.Location // source position of the GO keyword
}
```

Scripts that use `GO` and `GO <count>` parse with the SQL Server dialect, also without semicolons. Repeated batches are not expanded, and `SQL()` and `FormatAST` keep each `GO` on its own line. Code that enumerates `AST.Statements` must skip `*ast.BatchSeparator` nodes when it counts statements:

```go
tree, _ := gosqlx.ParseWithDialect("SELECT 1\nGO\nSELECT 2\nGO 3", keywords.DialectSQLServer)
for _, stmt := range tree.Statements {
    if sep, ok := stmt.(*ast.BatchSeparator); ok {
        fmt.Println("GO", sep.RepeatCount) // GO 0, then GO 3
        continue
    }
    fmt.Printf("%T\n", stmt) // *ast.SelectStatement
}
```

## T-SQL Procedural Statements

Since v1.19.0, the package has typed nodes for SQL Server procedural code. The statement nodes implement `Statement`. `StmtSpan` is an embedded span, not a statement, and `IfBranch`, `VariableDecl`, `CursorDecl`, `ExecArg` and `RoutineParam` are helper nodes that are not statements. Each statement node embeds `StmtSpan`, and each node has `Children()`, `SQL()` and pool release support, so `ast.Inspect`, `ast.Walk`, `ast.ReleaseAST` and SQL rendering work on them.

```go
type StmtSpan struct{ Pos, End models.Location } // End is exclusive
```

### Produced by the parser

The SQL Server dialect parser produces these types:

| Source | Node |
|---|---|
| `BEGIN ... END` | `*ast.BlockStatement` |
| `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` | `*ast.TryCatchStatement` |
| `IF ... ELSE IF ... ELSE` (since v1.20.0) | `*ast.IfStatement` |
| `WHILE` (since v1.20.0) | `*ast.WhileStatement` |
| `DECLARE` of variables, table variables and cursors (since v1.20.0) | `*ast.DeclareStatement` |
| `SET @v = ...`, `SET @v += ...`, `SET @c = CURSOR ...` (since v1.20.0) | `*ast.SetVariableStatement` |
| `PRINT`, `RETURN`, `THROW`, `RAISERROR` (since v1.20.0) | `*ast.PrintStatement`, `*ast.ReturnStatement`, `*ast.ThrowStatement`, `*ast.RaiserrorStatement` |
| `WAITFOR DELAY`, `WAITFOR TIME` (since v1.20.0) | `*ast.WaitForStatement` |
| `EXEC`, `EXECUTE` (since v1.20.0) | `*ast.ExecStatement` |
| `BREAK`, `CONTINUE` (since v1.21.0) | `*ast.BreakStatement`, `*ast.ContinueStatement` |
| `CREATE [OR ALTER]` or `ALTER` `PROCEDURE`, `PROC`, `FUNCTION` (since v1.21.0) | `*ast.CreateRoutineStatement` |

The statements inside a block are parsed as ordinary statements. A statement that cannot be parsed stays a `*ast.UtilityStatement` leaf, and a block that cannot be completed falls back to a verbatim `*ast.UtilityStatement`. Blocks nested past the parser depth limit (`MaxRecursionDepth`, 100) are typed while they are within the limit, and the innermost block that reaches it, or that holds a statement that reaches it, is kept verbatim. `HasOpaqueTSQL` reports that case, and nothing that parsed before is rejected. The statements added in v1.20.0 follow the same rule at top level and inside blocks: one that cannot be typed, or that its typed node would not write back with the same tokens, stays in its verbatim form (`*ast.SetStatement` for `SET @v`, `*ast.UtilityStatement` for the others). Each keeps its source in `Text`. A routine whose name, parameters or header cannot be typed stays a verbatim `*ast.UtilityStatement`; one whose body cannot be split into statements keeps the whole body as one such leaf. Cursor operations, `GOTO` and labels stay verbatim. Other dialects and `BEGIN TRAN[SACTION]` are unchanged. Before v1.19.0, these blocks were a verbatim `*ast.UtilityStatement` with `Kind` `"BEGIN"`.

```go
type BlockStatement struct {
    StmtSpan
    Body []Statement
    Text string // the block's source text; empty in hand-built trees; SQL() does not use it
}

type TryCatchStatement struct {
    StmtSpan
    Try, Catch []Statement
    Text       string // source text, as in BlockStatement
}
```

`Text` lets text-based analysis, such as the security scanner, see the block as before.

### Other procedural node types

The remaining node types are listed below. The parser produces all of them except `CursorOpStatement` and `GotoStatement`; it produces `LabelStatement` only for a label inside a block or body. The two are defined, traversable and renderable, so code can build them by hand. A later release will fill them in, so do not depend on their absence in parsed trees. The statement nodes the parser produces also have a `Text` field with their source text, as in `BlockStatement`.

```go
type IfStatement struct {
    StmtSpan
    Branches []*IfBranch // IF and ELSE IF branches in source order, not nested
    Else     Statement
}
type IfBranch struct {
    Condition Expression
    Then      Statement
    Pos       models.Location
}

type WhileStatement struct {
    StmtSpan
    Condition Expression
    Body      Statement
}

type DeclareStatement struct { // Vars and Cursor are exclusive
    StmtSpan
    Vars   []*VariableDecl
    Cursor *CursorDecl
}
type VariableDecl struct {
    Name     string
    DataType string // source spelling
    Default  Expression
    TableDef string // source spelling
    IsCursor bool
    Pos      models.Location
}
type CursorDecl struct {
    Name      string
    Options   []string // source order, upper case
    Query     Statement
    ReadOnly  bool
    ForUpdate bool
    UpdateOf  []string
    Pos       models.Location
}

type SetVariableStatement struct {
    StmtSpan
    Variable string
    Operator string
    Value    Expression
    Cursor   *CursorDecl
}

type PrintStatement struct {
    StmtSpan
    Message Expression
}

type ReturnStatement struct {
    StmtSpan
    Value Expression // nil for a bare RETURN
    Query Statement  // RETURN SELECT ... of an inline table-valued function; excludes Value
}

type ThrowStatement struct {
    StmtSpan
    Number, Message, State Expression // all nil for a rethrow
}

type RaiserrorStatement struct {
    StmtSpan
    Message, Severity, State Expression
    Args                     []Expression
    Options                  []string
}

type WaitForStatement struct {
    StmtSpan
    Kind  string // DELAY or TIME
    Value Expression
}

type ExecStatement struct {
    StmtSpan
    Keyword     string // EXEC or EXECUTE, as written
    ReturnVar   string
    Module      ObjectName
    ModuleVar   string
    Args        []*ExecArg
    Dynamic     []Expression
    DynamicArgs []*ExecArg
    As          string
    AsName      string
    AtServer    string
    AtSource    string
    Options     string // WITH clause, verbatim
}
type ExecArg struct {
    Name    string
    Value   Expression
    Default bool
    Output  bool
    Pos     models.Location
}

type CursorOpStatement struct { // OPEN, FETCH, CLOSE, DEALLOCATE
    StmtSpan
    Op       string
    Global   bool
    Cursor   string
    FetchDir string
    Offset   Expression
    Into     []string
}

type BreakStatement struct {
    StmtSpan
    Text string
}
type ContinueStatement struct {
    StmtSpan
    Text string
}

type GotoStatement struct {
    StmtSpan
    Label string
}
type LabelStatement struct {
    StmtSpan
    Name string
}

type CreateRoutineStatement struct { // CREATE, CREATE OR ALTER or ALTER of a procedure or function
    StmtSpan
    Text             string
    Kind             string // PROCEDURE or FUNCTION
    Keyword          string // PROC, PROCEDURE or FUNCTION, as written
    Alter            bool
    OrAlter          bool
    Name             ObjectName
    Params           []*RoutineParam
    ParamsParens     bool   // a procedure's parameters are written in parentheses
    Header           string // RETURNS, WITH and FOR REPLICATION, as written
    OmitAs           bool   // a function without AS before its body
    Body             []Statement
    BodyUnterminated StatementMarks
    External         string // AS EXTERNAL NAME; replaces Body
}
type RoutineParam struct {
    Name                            string
    DataType                        string
    Default                         Expression
    Output, ReadOnly, Varying, Null bool
    NotNull                         bool
    Out                             bool // Output is written OUT
    Pos                             models.Location
}
```

### `StatementKind`
```go
func StatementKind(s Statement) string
```

Returns a statement's leading kind for both the verbatim `*ast.UtilityStatement` and the typed nodes. It returns `BEGIN` for a `BlockStatement` and `BEGIN TRY` for a `TryCatchStatement`, so the result is the same for a typed node and for a verbatim block, except that a verbatim TRY/CATCH block reported `BEGIN`. A parsed `*ast.ExecStatement` returns `EXEC` or `EXECUTE` as written; one inside `INSERT ... EXEC` or built by hand without `Text` returns `EXEC`. `*ast.LabelStatement` returns `LABEL`. Routine kinds keep `PROC` versus `PROCEDURE`, and `CREATE OR ALTER` returns the `CREATE` kind. The typed raw statements (since v1.19.0) return the kinds their verbatim form reported: `COPY` for `CopyIntoStatement`, `CREATE TRIGGER`, `CREATE TASK`, `CREATE MATERIALIZED VIEW LOG` or `DROP MATERIALIZED VIEW LOG`, and `ALTER PACKAGE`, `ALTER PROCEDURE`, ... for `AlterCompileStatement` (see [Typed raw statements](#typed-raw-statements)). Other statements return the upper-cased `TokenLiteral()`. A nil statement returns an empty string.

### `(*AST).HasOpaqueTSQL`
```go
func (a *AST) HasOpaqueTSQL() bool
```

Reports whether a `*ast.UtilityStatement` occurs below a typed T-SQL statement, which means part of a block could not be typed. A top-level `UtilityStatement` alone does not count. A nil `*AST` returns false.

### `InsertDialectFields.Exec`
```go
type InsertDialectFields struct {
    Exec *ExecStatement // SQL Server INSERT ... EXEC source
    // ...
}
```

`Exec` is the first field of `InsertDialectFields`, so an unkeyed composite literal of that struct no longer compiles. Use keyed fields instead, for example `ast.InsertDialectFields{Top: top}`. `Exec` holds the source of an `INSERT ... EXEC`. It is reached through `InsertStatement.DialectExtras()`, and `Children()` and `SQL()` include it.

### Metadata extraction

`gosqlx.ExtractMetadata`, `ExtractTables`, `ExtractColumns` and `ExtractFunctions` now include the tables, columns and functions used inside SQL Server `BEGIN ... END` and `BEGIN TRY ... END TRY BEGIN CATCH ... END CATCH` blocks. They returned empty results for these blocks before. This also applies to `gosqlx analyze`, the MCP analyze and extract tools, and the C binding. For `BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END` the tables are `t1`, `t2` and `t3`. The linter also checks the statements inside blocks, as it does at top level. Security findings are unchanged.

### Example

```go
tree, err := gosqlx.ParseWithDialect(
    "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH",
    keywords.DialectSQLServer)
if err != nil {
    log.Fatal(err)
}
defer ast.ReleaseAST(tree)
for _, stmt := range tree.Statements {
    switch s := stmt.(type) {
    case *ast.TryCatchStatement:
        fmt.Println(ast.StatementKind(s), len(s.Try), len(s.Catch)) // BEGIN TRY 1 1
    case *ast.BlockStatement:
        fmt.Println(ast.StatementKind(s), len(s.Body))
    case *ast.UtilityStatement:
        fmt.Println(s.Kind) // verbatim fallback
    }
}
fmt.Println(tree.HasOpaqueTSQL()) // false

// OPEN is not typed, so it stays a verbatim leaf inside the block.
tree2, err := gosqlx.ParseWithDialect(
    "BEGIN SELECT 1; OPEN c; END", keywords.DialectSQLServer)
if err != nil {
    log.Fatal(err)
}
defer ast.ReleaseAST(tree2)
if block, ok := tree2.Statements[0].(*ast.BlockStatement); ok {
    fmt.Println(ast.StatementKind(block), len(block.Body), tree2.HasOpaqueTSQL()) // BEGIN 2 true
}
```

## Routine bodies of other dialects

Since v1.21.0 the parser reads the bodies of PL/SQL, PL/pgSQL, MySQL and MariaDB routines, events and blocks. The statement stays a `*ast.UtilityStatement`: its `Text` is what `SQL()` and the formatter write back, and `Body` is the parsed form for analysis, so changing `Body` does not change the output. A `CREATE TRIGGER` has its statements in `CreateTriggerStatement.Body`. SQL Server routines have their own type, `*ast.CreateRoutineStatement`.

```go
type RoutineBody struct {
    Language       string         // "PL/SQL", "plpgsql", "sql"; "SQL" for MySQL and MariaDB
    Names          []string       // parameters and variables visible in the whole body
    Declarations   *ProcedurePart // Oracle package body: declarations before the routines
    Statements     []Statement
    Initialization *ProcedurePart // Oracle package body: the BEGIN section
}

type ProcedureStatement struct { // BEGIN, IF, CASE, LOOP, ASSIGN, OPEN, FETCH, ...
    StmtSpan
    Kind, Label, Text string
    Names             []string      // names declared here
    Exprs             []Expression  // operands
    Query             Statement     // the query of a cursor, FORALL or a labelled statement
    Parts             []ProcedurePart
}

type ProcedurePart struct { // a branch or section: THEN, ELSE, DECLARE, EXCEPTION, ...
    Word       string
    Condition  Expression
    Statements []Statement
    Pos        models.Location
}
```

SQL statements in a body have their usual types. One that cannot be parsed is a `*ast.UtilityStatement` without a `Body`, and `UncheckedStatements` lists it. `Body` is nil when the routine cannot be read as a whole, for example a function in another language, and then the routine itself is listed.

```go
tree, err := gosqlx.ParseWithDialect(
    "CREATE PROCEDURE p(IN x INT) BEGIN IF x > 0 THEN DELETE FROM t WHERE id = x; END IF; END",
    keywords.DialectMySQL)
if err != nil {
    log.Fatal(err)
}
fmt.Println(gosqlx.ExtractTables(tree)) // [t]
```

## Typed raw statements

Since v1.19.0, statements that earlier releases kept as a verbatim `*ast.UtilityStatement` parse to typed nodes. The verbatim scan still decides where each statement starts and ends and whether it is accepted; the typed node is built from the same tokens, and a statement outside the typed grammar stays a `UtilityStatement`. `ast.StatementKind` returns the same kind for both forms, and AST JSON names the new type (`"type": "CopyIntoStatement"`).

Each node keeps the source text in `Text`, has `SQL()` and `RenderSQL(ast.DDLStyle)`, exposes nested expressions and statements through `Children()` (so `ast.Walk`, `ast.Inspect` and visitors reach trigger and task bodies), and is released with the tree. `SQL()` writes dialect-neutral source text in the statement's own spelling.

| Type | Statement | `StatementKind` | Main fields |
|------|-----------|-----------------|-------------|
| `CopyIntoStatement` | Snowflake `COPY INTO` | `COPY` | `Into`, `IntoLocation`, `Columns`, `From`, `FromLocation`, `FromQuery`, `Options []StatementOption` (`Option(name)` looks one up) |
| `CreateTriggerStatement` | `CREATE TRIGGER` (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite) | `CREATE TRIGGER` | `Name`, `Period`, `Events []TriggerEvent`, `Table`, `Scope`, `Referencing`, `ForEach`, `When`, `Exec *TriggerExecBody`, `Body []Statement`, `BodyUnterminated` |
| `CreateTaskStatement` | Snowflake `CREATE TASK` | `CREATE TASK` | `Name`, `Options []StatementOption` (`Warehouse()`, `Schedule()`), `After`, `When`, `Body` |
| `MaterializedViewLogStatement` | Oracle `CREATE` / `DROP MATERIALIZED VIEW LOG` | `CREATE MATERIALIZED VIEW LOG`, `DROP MATERIALIZED VIEW LOG` | `Drop`, `Table`, `Attributes`, `WithItems`, `WithColumns`, `NewValues`, `Purge *MaterializedViewLogPurge`, `ForRefresh` |
| `AlterCompileStatement` | Oracle `ALTER PACKAGE \| PROCEDURE \| FUNCTION \| TRIGGER \| TYPE ... COMPILE` | `ALTER PACKAGE`, `ALTER PROCEDURE`, ... | `ObjectType`, `Name`, `Debug`, `Unit`, `Parameters []StatementOption`, `ReuseSettings` |

`CreateTriggerStatement` reuses `TriggerEvent`, `TriggerPeriod`, `TriggerReferencing` and `TriggerExecBody`, which gained `TriggerEventOther` with `TriggerEvent.Name`, `TriggerPeriodFor`, `TriggerPeriodUnspecified` and the `OLD | NEW | PARENT` referencing kinds. A PL/SQL or compound trigger body stays a verbatim leaf inside `Body`.

### `StatementOption`
```go
type StatementOption struct {
    Name   string              // FILE_FORMAT, PARTITION BY, PCTFREE
    Form   StatementOptionForm // OptionEquals, OptionSpaced or OptionFlag
    Value  string              // a single value as written
    Values []string            // a parenthesized value list
    // ...
}
```

One option of a typed raw statement: a Snowflake `COPY INTO` or `CREATE TASK` option, an Oracle physical attribute or compiler parameter.

### `SetSourceText` and `CurrentSourceText`
```go
func SetSourceText(s Statement, text string)
func CurrentSourceText(s Statement) string
```

`SetSourceText` records a node's `Text` together with how the node renders. `CurrentSourceText` returns that text only while the node still renders the same (and `""` once it is stale or for other statements), so text-based analysis (the security scanner, for one) can tell when a parsed node was changed afterwards and fall back to its current fields.

### Other new fields

- `Identifier.Pseudo`: `PseudoColumnRownum` marks an unquoted, unqualified Oracle `ROWNUM` under the Oracle dialect.
- `TableReference.Stage`: a Snowflake stage reference (`@stage/path`, `@db.schema.stage`, `@~`, `@%table`); `Name` holds the location as written. Metadata extraction does not report stages as tables.
- `FieldAccessExpression.QuoteStyle`: the delimiter of a quoted field, `"` or SQL Server `[`.
- `TableOption.Pos` and `AlterTableOperation.Pos`: the position of the option's or action's first word. Unkeyed composite literals of these structs no longer compile; use keyed fields.
- `SelectExtras.Model` (`*ModelClause`): the Oracle `MODEL` clause of a query, kept as the text after the `MODEL` keyword; transpiling it to another dialect is refused.

## CTE and Set Operations

### `WithClause`
```go
type WithClause struct {
    Recursive bool
    CTEs      []*CommonTableExpr
    Pos       models.Location
}
```

### `CommonTableExpr`
```go
type CommonTableExpr struct {
    Name         string
    Columns      []string
    Statement    Statement
    ScalarExpr   Expression // ClickHouse scalar CTE
    Materialized *bool      // nil = default, true = MATERIALIZED, false = NOT MATERIALIZED
    Pos          models.Location
    Search       *CTESearchClause
    Cycle        *CTECycleClause
    NameQuote    NameQuote
    ColumnQuotes []NameQuote
}
```

`Search` and `Cycle` hold recursive CTE clauses for PostgreSQL and Oracle, or are nil when absent. `CTESearchClause` exposes `Breadth bool` (false means DEPTH FIRST), `By []string`, `Set string` and `Pos models.Location`. `CTECycleClause` exposes `Columns []string`, `Set string`, `To Expression`, `Default Expression`, `Using string` (PostgreSQL path column) and `Pos models.Location`.

### `SetOperation`
```go
type SetOperation struct {
    Left     Statement // Can be SelectStatement or another SetOperation
    Operator string    // UNION, EXCEPT, INTERSECT
    All      bool
    Right    Statement // SelectStatement, or a SetOperation for "A EXCEPT (B UNION C)"

    LeftParenthesized  bool // Left was written as "(query)"
    RightParenthesized bool // Right was written as "(query)"
}
```

`LeftParenthesized` / `RightParenthesized` record operand parentheses, as in
`(SELECT 1) UNION (SELECT 2)`. `SQL()` and the formatters emit them, and always
parenthesize a `Right` operand that is itself a `SetOperation`.

## Grouping Set Types

### `RollupExpression`
```go
type RollupExpression struct {
    Expressions []Expression
}
```

### `CubeExpression`
```go
type CubeExpression struct {
    Expressions []Expression
}
```

### `GroupingSetsExpression`
```go
type GroupingSetsExpression struct {
    Sets [][]Expression
}
```

**Example:**
```go
// ROLLUP
sql := "SELECT region, product, SUM(sales) FROM orders GROUP BY ROLLUP(region, product)"
ast, _ := gosqlx.Parse(sql)
```

## Window Function Types

### `WindowSpec`
```go
type WindowSpec struct {
    Name        string // Named window: OVER w, or WINDOW w AS (...)
    BaseWindow  string // Window that a parenthesized spec refines: OVER (w ORDER BY x)
    PartitionBy []Expression
    OrderBy     []OrderByExpression
    FrameClause *WindowFrame
}
```

### `WindowFrame`
```go
type WindowFrame struct {
    Type    string            // ROWS, RANGE or GROUPS
    Start   WindowFrameBound
    End     *WindowFrameBound // nil when only a start is written
    Exclude string            // CURRENT ROW, GROUP, TIES, NO OTHERS or empty
}
```

### `WindowFrameBound`
```go
type WindowFrameBound struct {
    Type  string     // CURRENT ROW, UNBOUNDED PRECEDING, etc.
    Value Expression // Offset for PRECEDING or FOLLOWING
}
```

**Example:**
```go
// Window function with frame
sql := "SELECT date, amount, SUM(amount) OVER (ORDER BY date ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) as rolling_sum FROM transactions"
ast, _ := gosqlx.Parse(sql)
```

## Expression Types

### `Identifier`
```go
type Identifier struct {
    Name       string
    Table      string          // optional qualifier; "db.t" for db.t.col
    Pos        models.Location
    Quoted     bool            // Name was an ANSI double-quoted identifier
    Quotes     NameQuote       // which parts were delimited and must stay delimited
    QuoteStyle rune            // '"', '`' or '[' as written; 0 when nothing was delimited
}
```

`QuoteStyle` records the opening delimiter the source used: `"` (ANSI), `` ` `` (MySQL, MariaDB, ClickHouse) or `[` (SQL Server). `SQL()`, the formatter and fingerprints write quoted identifiers back with the same delimiters, so a MySQL `` `select` `` stays a name. Statement, table and column names carry the same information in `NameQuote` fields, such as `TableReference.NameQuote` and `TableReference.AliasQuote`.

`NameQuote` is the compact metadata type used by `Identifier.Quotes` and name fields. It records delimiter style and which name parts must stay delimited; the parser sets it. Its recorded style takes precedence over `Identifier.QuoteStyle`.

### `LiteralValue`
```go
type LiteralValue struct {
    Value interface{}
    Type  string // INTEGER, FLOAT, STRING, BOOLEAN, NULL, ...
    // unexported extras: introducer and escape metadata
}
```

String literals keep their introducer and escape rules. Read them with `DialectExtras()`, which returns a `LiteralExtras` value, and change them through `EnsureExtras()` or `SetRawBackslash()`:

```go
type LiteralExtras struct {
    Prefix       string // N, X, B or a MySQL introducer such as _utf8mb4; "" for a plain string
    RawBackslash bool   // backslash is an ordinary character in the source dialect
}
```

```go
tree, _ := gosqlx.ParseWithDialect("SELECT N'abc', X'0F', _utf8mb4'hi' FROM t", keywords.DialectMySQL)
sel := tree.Statements[0].(*ast.SelectStatement)
lit := sel.Columns[2].(*ast.LiteralValue)
fmt.Println(lit.DialectExtras().Prefix) // _utf8mb4
fmt.Println(tree.SQL())                 // SELECT N'abc', X'0F', _utf8mb4'hi' FROM t
```

### `BinaryExpression`
```go
type BinaryExpression struct {
    Left       Expression
    Operator   string
    Right      Expression
    Not        bool
    PipesOr    bool                  // MySQL || meaning OR
    BitwiseXor bool                  // ^ is bitwise XOR (MySQL, MariaDB, SQL Server), not exponentiation
    CustomOp   *CustomBinaryOperator // PostgreSQL custom operators
    Extras     *BinaryExtras         // LIKE ... ESCAPE; nil when absent
    Pos        models.Location
}
```

`^` is exponentiation in PostgreSQL and bitwise XOR in MySQL, MariaDB and SQL Server. The parser records the XOR meaning in `BitwiseXor`, and `gosqlx.Transpile` uses it to write `POWER()`, `#`, `BITXOR()` or `bitXor()` for the target dialect.

**Supported Operators:**
- Arithmetic: `+`, `-`, `*`, `/`, `%`
- Comparison: `=`, `!=`, `<>`, `<`, `>`, `<=`, `>=`
- Logical: `AND`, `OR`, `NOT`
- PostgreSQL JSON/JSONB: `->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?|`, `?&`, `#-`

**Example:**
```go
// PostgreSQL JSON operators
sql := "SELECT data->>'name' AS name, data->'address'->>'city' AS city FROM users"
ast, _ := gosqlx.Parse(sql)
```

### `FunctionCall`
```go
type FunctionCall struct {
    Name      string
    Arguments []Expression
    Distinct  bool          // DISTINCT keyword in aggregate
    Filter    Expression    // FILTER (WHERE ...) clause
    OrderBy   []OrderByExpression // ORDER BY inside aggregate
    Over      *WindowSpec   // Window specification
}
```

**Enhancements:**
- `Filter` - SQL:2003 T612 FILTER clause for conditional aggregation
- `OrderBy` - ORDER BY inside aggregates (STRING_AGG, ARRAY_AGG, JSON_AGG, etc.)

**Example:**
```go
// FILTER clause
sql := "SELECT COUNT(*) FILTER (WHERE status = 'active') AS active_count FROM users"
ast, _ := gosqlx.Parse(sql)

// ORDER BY in aggregate
sql := "SELECT STRING_AGG(name, ', ' ORDER BY name DESC NULLS LAST) FROM users"
ast, _ := gosqlx.Parse(sql)
```

### `CaseExpression`
```go
type CaseExpression struct {
    Value       Expression // CASE value WHEN ...; nil for a searched CASE
    WhenClauses []WhenClause
    ElseClause  Expression
}

type WhenClause struct {
    Condition Expression
    Result    Expression
}
```

### `InExpression`
```go
type InExpression struct {
    Expr     Expression
    List     []Expression // IN (1, 2, 3)
    Subquery Statement    // IN (SELECT ...)
    Not      bool
}
```

### `BetweenExpression`
```go
type BetweenExpression struct {
    Expr  Expression
    Not   bool
    Lower Expression
    Upper Expression
}
```

### `SubqueryExpression`
```go
type SubqueryExpression struct {
    Subquery Statement
}
```

**Enhancement:**
- Derived tables in FROM clause: `(SELECT ...) AS alias`

## Supporting Types

### `JoinClause`
```go
type JoinClause struct {
    Type      string         // INNER, LEFT, RIGHT, FULL, CROSS, NATURAL
    Left      TableReference // Copy of the left side; From[0] owns the first one
    Right     TableReference // The joined table
    Condition Expression     // ON condition (nil for USING / CROSS / NATURAL)
    Using     []Expression   // USING (col, ...) columns
}
```

### `OrderByExpression`
```go
type OrderByExpression struct {
    Expression Expression
    Ascending  bool  // true for ASC (default), false for DESC
    NullsFirst *bool // nil when not written, true for NULLS FIRST, false for NULLS LAST
}
```

**Example:**
```go
// NULLS FIRST/LAST
sql := "SELECT * FROM users ORDER BY last_login DESC NULLS LAST"
ast, _ := gosqlx.Parse(sql)
```

### `TableReference`
```go
type TableReference struct {
    Name        string
    Alias       string
    Subquery    *SelectStatement // Derived table: (SELECT ...) alias
    Lateral     bool             // PostgreSQL LATERAL JOIN
    NameQuote   NameQuote        // delimited parts of Name
    AliasQuote  NameQuote        // delimited parts of Alias
    Pivot       *PivotClause     // PIVOT (...)
    Unpivot     *UnpivotClause   // UNPIVOT (...)
    SetSubquery *SetOperation    // Derived table whose body is a set operation
    Modifiers   *TableModifiers  // Rarer table modifiers; nil when absent
    // ... Final, Only, TableHints, TableFunc, TimeTravel and other dialect fields
}
```

`Modifiers` holds TABLESAMPLE / SAMPLE, Oracle flashback and `@dblink`, MySQL `PARTITION` selection and index hints, SQLite `INDEXED BY`, the SQL Server `OPENJSON ... WITH` schema and a derived `VALUES` table. Read it with `DialectModifiers()` and write it after `EnsureModifiers()`; see [Dialect extension fields](#dialect-extension-fields).

`TableModifiers.Sample *SampleClause` holds ClickHouse `SAMPLE k [OFFSET m]` on a table in a FROM list with joins or several tables. A lone FROM table keeps it on `SelectStatement.Sample`. This differs from `TableModifiers.TableSample`, which holds TABLESAMPLE / SAMPLE row-sampling clauses.

**Enhancement:**
- `Lateral` - PostgreSQL LATERAL JOIN support

At most one of `Subquery` and `SetSubquery` is set. A derived table whose body is a
single `SELECT` (including one with a `WITH` clause or extra parentheses, as in
`FROM ((SELECT 1)) t`) is held in `Subquery`; one whose body is a set operation, as in
`FROM (SELECT a FROM t1 UNION SELECT a FROM t2) u`, is held in `SetSubquery`.

**Example:**
```go
// LATERAL JOIN
sql := "SELECT u.name, r.order_date FROM users u, LATERAL (SELECT * FROM orders WHERE user_id = u.id ORDER BY order_date DESC LIMIT 3) r"
ast, _ := gosqlx.Parse(sql)
```

### `FetchClause`
```go
type FetchClause struct {
    OffsetValue *int64     // OFFSET n ROWS
    FetchValue  *int64     // FETCH n ROWS
    FetchType   string     // "FIRST" or "NEXT"
    IsPercent   bool       // PERCENT keyword
    WithTies    bool       // WITH TIES keyword
    FetchExpr   Expression // row count that is not a plain integer
}
```

**Example:**
```go
// FETCH FIRST with TIES
sql := "SELECT * FROM users ORDER BY score DESC FETCH FIRST 10 ROWS WITH TIES"
ast, _ := gosqlx.Parse(sql)
```

### `PivotClause` and `UnpivotClause`
```go
type PivotClause struct {
    AggregateFunction Expression       // e.g. SUM(sales)
    AggregateAlias    string           // alias of AggregateFunction
    ExtraAggregates   []PivotAggregate // second and later aggregates (Oracle, BigQuery)
    PivotColumn       string
    InValues          []string
    Pos               models.Location
    PivotExtensions                    // XML, dynamic IN lists, source aliases
}

type PivotAggregate struct {
    Function Expression
    Alias    string
}

type UnpivotClause struct {
    NullHandling     string   // "", "INCLUDE NULLS" or "EXCLUDE NULLS"
    ValueColumn      string
    ValueColumns     []string // multi-column UNPIVOT
    NameColumn       string
    InColumns        []string
    Pos              models.Location
    SourceAlias      string
    SourceAliasQuote NameQuote
}
```

`AggregateAlias`, `ExtraAggregates`, `NullHandling` and `ValueColumns` are additions in v1.17.0. `NullHandling` has type `string`. In multi-column UNPIVOT, `ValueColumns` holds the target column set, `ValueColumn` is empty, and each `InColumns` entry holds a parenthesized source column set with its optional label. `ast.UnpivotNullHandling(s)` normalizes a `NullHandling` value. Quoted aliases and value columns keep their source delimiters when rendered.

## Dialect Extension Fields

Dialect-specific clauses that most statements never use live behind optional pointers, so common statements do not carry them. These are:

| Field | Type | Holds |
|---|---|---|
| `SelectStatement.Extras` | `*SelectExtras` | SELECT modifiers, INTO, LIMIT BY, ROWS EXAMINED, INTERPOLATE, query hints, output formats |
| `InsertStatement.Extras` | `*InsertDialectFields` | INSERT modifiers (MySQL `IGNORE`, SQLite `OR REPLACE`, Snowflake `OVERWRITE`), PostgreSQL `OVERRIDING`, the MySQL row alias and other INSERT clauses |
| `UpdateStatement.Extras`, `DeleteStatement.Extras` | `*DMLTargetFields` | modifiers, TOP, ONLY, extra targets, joins, OUTPUT, ORDER BY / LIMIT, RETURNING INTO |
| `FunctionCall.Extras` | `*FunctionExtras` | `GROUP_CONCAT ... SEPARATOR`, Oracle KEEP |
| `BinaryExpression.Extras` | `*BinaryExtras` | `LIKE ... ESCAPE` |
| `TableReference.Modifiers` | `*TableModifiers` | sampling, partitions, index hints, derived `VALUES` |

Read them through `DialectExtras()` (or `DialectModifiers()` for a table reference). It returns a copy of the struct by value (the zero value when the pointer is nil), so callers need no nil check, and assigning to a field of the copy does not change the node. The copy is shallow: slices and pointers inside it still refer to the node's data, so treat them as read-only. To change a node, call `EnsureExtras()` (or `EnsureModifiers()`); it allocates the struct when needed and returns a pointer to it:

```go
sel := tree.Statements[0].(*ast.SelectStatement)
if sel.DialectExtras().Into != nil { // safe when sel.Extras is nil
    // SELECT ... INTO
}
sel.EnsureExtras().OutputFormat = "JSON" // allocates sel.Extras if needed
```

## Object Pool Functions

### `NewAST() *AST`
Get AST from pool.

```go
astObj := ast.NewAST()
defer ast.ReleaseAST(astObj)
```

### `ReleaseAST(a *AST)`
Return AST to pool.

### `Get...` and `Put...` functions
Node types have their own pools for code that builds trees by hand, such as `GetSelectStatement` and `PutSelectStatement`, or `GetIdentifier` and `PutIdentifier`. A node that is part of a tree passed to `ReleaseAST` must not also be returned with a `Put` function.

```go
stmt := ast.GetSelectStatement()
defer ast.PutSelectStatement(stmt)
```

## Visitor Pattern

### Interface: `Visitor`
```go
type Visitor interface {
    Visit(node Node) (w Visitor, err error)
}
```

`Walk` visits the children of a node with the returned visitor. Return nil to skip them, or an error to stop the walk.

**Example:**
```go
type TableCollector struct {
    Tables []string
}

func (tc *TableCollector) Visit(node ast.Node) (ast.Visitor, error) {
    if sel, ok := node.(*ast.SelectStatement); ok {
        for _, from := range sel.From {
            tc.Tables = append(tc.Tables, from.Name)
        }
    }
    return tc, nil
}

collector := &TableCollector{}
if err := ast.Walk(collector, astNode); err != nil {
    log.Fatal(err)
}
fmt.Printf("Tables: %v\n", collector.Tables)
```
