# GoSQLX Architecture Documentation


## Table of Contents
- [System Overview](#system-overview)
- [Package Structure](#package-structure)
- [Component Architecture](#component-architecture)
- [Token Type System (ARCH-002)](#token-type-system-arch-002)
- [Data Flow](#data-flow)
- [Memory Management](#memory-management)
- [Concurrency Model](#concurrency-model)
- [Design Patterns](#design-patterns)
- [Performance Architecture](#performance-architecture)
- [LSP Architecture](#lsp-architecture)
- [Linter Architecture](#linter-architecture)
- [Security Scanner Architecture](#security-scanner-architecture)
- [MCP Architecture](#mcp-architecture)

## System Overview

GoSQLX is a production-ready, high-performance SQL parsing library with comprehensive dialect support, security scanning, linting capabilities, and full Language Server Protocol (LSP) integration for IDE tooling.

### Core Design Principles

1. **Zero-Copy Operations**: Minimize memory allocations by working directly with byte slices
2. **Object Pooling**: Reuse expensive objects through sync.Pool
3. **Immutable Tokens**: Tokens are immutable once created - safe for concurrent access
4. **Stateless Parsing**: Parser maintains no global state - enables horizontal scaling
5. **Unicode-First**: Full UTF-8 support throughout (8 languages validated)
6. **Multi-Dialect**: Support for PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery, Redshift, ClickHouse, DuckDB and generic SQL
7. **Type-Safe Dispatch**: O(1) integer-based token type comparisons
8. **Lock-Free Metrics**: Atomic counters for production observability

### High-Level Architecture

```
┌────────────────────────────────────────────────────────────────────────────────┐
│                          Application Layer & Tools                             │
│  ┌─────────────┬──────────────┬──────────────┬─────────────┬───────────────┐  │
│  │ CLI Tool    │ LSP Server   │  Linter      │  Security   │  MCP Server   │  │
│  │ (validate,  │ (JSON-RPC    │  (30 rules:  │  Scanner    │  (7 tools,    │  │
│  │  format,    │  handler,    │   L001-L030, │  (injection │   HTTP,       │  │
│  │  analyze,   │  rate limit, │   style,     │   detection)│   bearer auth,│  │
│  │  parse)     │  doc mgmt)   │   safety)    │             │   streaming)  │  │
│  └─────────────┴──────────────┴──────────────┴─────────────┴───────────────┘  │
└────────────────────────────────────────────────────────────────────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│                    GoSQLX API (pkg/gosqlx)                        │
│  High-level API providing SQL parsing, validation, formatting     │
└───────────────────────────────────────────────────────────────────┘
                                ▼
┌──────────────┬────────────────────────┬──────────────────────────┐
│  Tokenizer   │      Parser            │         AST              │
│  (zero-copy, │  (recursive descent,   │  (14 statement types,    │
│   120+ token │   14 statement types,  │   pooled nodes,          │
│   types,     │   PostgreSQL features, │   visitor pattern)       │
│   dialect    │   window functions)    │                          │
│   support)   │                        │                          │
├──────────────┼────────────────────────┼──────────────────────────┤
│  Object Pool │    Token Stream        │    Node Factory          │
│  (tokenizer, │  (position tracking,   │  (statement/expression   │
│   parser,    │   conversion layer)    │   pooling)               │
│   AST pools) │                        │                          │
└──────────────┴────────────────────────┴──────────────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│       Core Models, Error Handling, Metrics & Keywords             │
│  ┌──────────┬──────────┬──────────┬──────────┬─────────────────┐ │
│  │ Models   │ Errors   │ Metrics  │ Keywords │ Configuration   │ │
│  │ (Token,  │ (codes,  │ (atomic  │ (11 SQL  │ (YAML-based,    │ │
│  │  Span,   │  pos.    │  counters│  dialect │  linter, format │ │
│  │  Loc.)   │  track)  │  )       │  names)  │  security opts) │ │
│  └──────────┴──────────┴──────────┴──────────┴─────────────────┘ │
└───────────────────────────────────────────────────────────────────┘
```

## Package Structure

The codebase is organized into focused packages with clear responsibilities. Run `task coverage` for current test coverage:

### Core Packages (Foundation Layer)

- **pkg/models**: Core data structures
  - Token, TokenType with 120+ types and helper methods (IsKeyword, IsOperator, etc.)
  - Span, Location for position tracking
  - Whitespace types (space, newline, tab, comments)
  - O(1) token type categorization

- **pkg/errors**: Structured error handling
  - Error codes (E1001 through E4002, see [Error Codes](ERROR_CODES.md))
  - Position tracking with line/column information
  - Context preservation for debugging
  - Integration with LSP diagnostics

- **pkg/metrics**: Performance monitoring
  - Atomic counters (lock-free, race-free)
  - Pool get and put counters
  - Query/token/byte counters
  - Production observability integration

- **pkg/config**: Configuration management
  - YAML-based configuration (.gosqlx.yml)
  - Format options (indent, keyword case, line length)
  - Linter rule configuration
  - Security scanning options
  - Multi-dialect settings

### SQL Processing (Core Engine)

- **pkg/sql/tokenizer**: Zero-copy SQL lexer
  - 120+ token types with range-based categorization
  - Multi-dialect keyword recognition (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery, Redshift, ClickHouse, DuckDB and generic SQL)
  - Unicode-aware identifier processing
  - Position tracking (line, column, byte offset)
  - Object pooling for performance

- **pkg/sql/parser**: Recursive descent parser
  - Modular architecture (9 files: parser.go, select.go, dml.go, cte.go, expressions.go, window.go, grouping.go, alter.go, ddl.go)
  - 14 SQL statement types
  - PostgreSQL-specific features (LATERAL, DISTINCT ON, FILTER, JSON operators)
  - Window functions (OVER, PARTITION BY, frame clauses)
  - CTEs and set operations (UNION, EXCEPT, INTERSECT)
  - GROUPING SETS, ROLLUP, CUBE support
  - Max recursion depth protection (100 levels)

- **pkg/sql/ast**: Abstract Syntax Tree
  - 14 statement types, 20+ expression types
  - Visitor pattern for tree traversal
  - Object pooling for nodes
  - Immutable design for concurrent access

- **pkg/sql/token**: Token type definitions
  - Internal token representation for parser
  - Token conversion layer (models.Token → token.Token)

- **pkg/sql/keywords**: SQL keyword categorization
  - 11 SQL dialects (`keywords.AllDialects()`), with aliases resolved by `keywords.ResolveDialect`
  - 120+ keywords organized by category
  - O(1) keyword lookup via maps
  - Reserved/non-reserved classification

- **pkg/sql/security**: SQL injection detection
  - Pattern types for tautologies, comment bypasses, UNION injection, stacked queries, time-based, boolean-based and out-of-band attacks, dangerous functions and oversized input
  - 4 severity levels (CRITICAL, HIGH, MEDIUM, LOW)
  - Pre-compiled regex patterns (sync.Once initialization)
  - AST-based analysis
  - Integration with CLI analyze command

- **pkg/sql/monitor**: Query monitoring
  - Query pattern tracking
  - Duration metrics
  - Error rate calculation
  - Production performance analysis

### Tools & Integration (Application Layer)

- **pkg/gosqlx**: Main API surface
  - High-level API for parsing, validation, formatting
  - Convenience wrappers around core components
  - Error handling and recovery

- **pkg/lsp**: Language Server Protocol implementation
  - **Architecture**: Server → Handler → Documents
  - **server.go**: JSON-RPC 2.0 message handling over stdio
  - **handler.go**: Request/notification dispatcher (13 methods: initialize, hover, completion, formatting, documentSymbol, signatureHelp, codeAction, semanticTokens/full, definition, references, prepareRename, rename, shutdown)
  - **documents.go**: Document manager with incremental sync
  - **protocol.go**: LSP type definitions (requests, responses, diagnostics)
  - **Features**: Rate limiting (100 req/sec), content limits (10MB messages, 5MB documents), UTF-8 safe position handling
  - **Integration**: Used by VSCode extension and other LSP clients

- **pkg/mcp**: MCP server - Config, BearerAuthMiddleware, 7 tool handlers, Server (thin adapter over pkg/gosqlx, pkg/linter, pkg/sql/security)

- **pkg/linter**: SQL linting and style checking
  - **Architecture**: Linter → Rules → Context
  - **linter.go**: Linting engine with file/directory support
  - **rule.go**: Rule interface (Check, Fix, CanAutoFix methods)
  - **context.go**: Linting context with tokens, AST, and SQL content
  - **30 Built-in Rules (L001-L030)**, see the [Linting Rules reference](LINTING_RULES.md):
    - **Whitespace** (6 rules): L001 (trailing whitespace), L002 (mixed indentation), L003 (consecutive blank lines), L004 (indentation depth), L005 (long lines), L010 (redundant whitespace)
    - **Style** (3 rules): L006 (column alignment), L008 (comma placement), L009 (aliasing consistency)
    - **Keywords** (1 rule): L007 (keyword case consistency)
    - **Safety** (5 rules): L011-L015 (DELETE/UPDATE without WHERE, DROP without IF EXISTS, TRUNCATE, SELECT INTO OUTFILE)
    - **Performance** (8 rules): L016-L023 (SELECT *, full scans, leading wildcards, NOT IN with NULL, and more)
    - **Naming** (7 rules): L024-L030 (table aliases, reserved keywords, implicit INSERT columns, UNION vs UNION ALL, and more)
  - **Auto-fix Support**: 9 of the 30 rules (L001, L002, L003, L006, L007, L008, L009, L010, L021) support automatic fixes
  - **Integration** — `gosqlx.Lint` and `gosqlx lint --profile full` use `rules.FullRules` (L001-L030). The CLI defaults to the same ten style rules as MCP `lint_sql`.

- **pkg/compatibility**: Compatibility layer for API evolution

### Command-Line Interface

- **cmd/gosqlx**: Production-ready CLI tool
  - Commands: validate, format, analyze, parse, lsp, lint, config
  - Multi-file and directory support
  - Exit codes for CI/CD integration
  - Progress indicators and colored output
  - Configuration file support (.gosqlx.yml)

### Supported SQL Statements (14 types)

**DML (6)**: SELECT, INSERT, UPDATE, DELETE, MERGE, TRUNCATE

**DDL (8)**: CREATE TABLE, CREATE VIEW, CREATE MATERIALIZED VIEW, CREATE INDEX,
ALTER TABLE, ALTER (generic), DROP, REFRESH MATERIALIZED VIEW

**Query Composition (2)**: WITH (CTEs), Set Operations (UNION/EXCEPT/INTERSECT)

## Token Type System (ARCH-002)

**Design Decision**: GoSQLX uses a comprehensive token type system with 120+ distinct token types for O(1) categorization, compared as integers instead of strings.

### Token Type Architecture

```go
// TokenType represents the type of a SQL token
type TokenType int

// Range-based categorization for O(1) type checking
const (
    // Token ranges (non-overlapping for fast dispatch)
    TokenRangeBasicStart      TokenType = 10   // Basic tokens
    TokenRangeBasicEnd        TokenType = 30
    TokenRangeStringStart     TokenType = 30   // String literals
    TokenRangeStringEnd       TokenType = 50
    TokenRangeOperatorStart   TokenType = 50   // Operators
    TokenRangeOperatorEnd     TokenType = 150
    TokenRangeKeywordStart    TokenType = 200  // SQL keywords
    TokenRangeKeywordEnd      TokenType = 500
    TokenRangeDataTypeStart   TokenType = 430  // Data types
    TokenRangeDataTypeEnd     TokenType = 450
)
```

### Token Categories (120+ types)

1. **Special Tokens (2)**
   - EOF, Unknown

2. **Basic Tokens (6)**
   - Word, Number, Char, Whitespace, Identifier, Placeholder

3. **String Literals (10)**
   - SingleQuotedString, DoubleQuotedString, TripleSingleQuoted, TripleDoubleQuoted
   - DollarQuotedString, ByteString, NationalString, EscapedString, UnicodeString, HexString

4. **Operators (75)**
   - **Arithmetic**: Plus, Minus, Mul, Div, Mod, DuckIntDiv
   - **Comparison**: Eq, DoubleEq, Neq, Lt, Gt, LtEq, GtEq, Spaceship
   - **Logical**: And, Or, Not
   - **Bitwise**: Ampersand, Pipe, Caret, ShiftLeft, ShiftRight
   - **JSON/JSONB (PostgreSQL)**: Arrow (->), LongArrow (->>), HashArrow (#>), HashLongArrow (#>>), AtArrow (@>), ArrowAt (<@), QuestionPipe (?|), QuestionAnd (?&)
   - **String**: StringConcat (||)
   - **Punctuation**: Comma, Period, Colon, DoubleColon, Semicolon, LParen, RParen, LBracket, RBracket, LBrace, RBrace

5. **SQL Keywords (100+)**
   - **DML**: SELECT, INSERT, UPDATE, DELETE, FROM, WHERE, JOIN, GROUP BY, ORDER BY
   - **DDL**: CREATE, ALTER, DROP, TABLE, INDEX, VIEW, COLUMN, DATABASE
   - **CTE/Set Ops**: WITH, RECURSIVE, UNION, EXCEPT, INTERSECT, ALL
   - **Window Functions**: OVER, PARTITION, ROWS, RANGE, UNBOUNDED, PRECEDING, FOLLOWING, CURRENT, FILTER
   - **Joins**: INNER, LEFT, RIGHT, FULL, CROSS, NATURAL, LATERAL, USING
   - **Constraints**: PRIMARY, KEY, FOREIGN, REFERENCES, UNIQUE, CHECK, DEFAULT
   - **Aggregates**: COUNT, SUM, AVG, MIN, MAX
   - **Data Types**: INT, VARCHAR, TEXT, TIMESTAMP, BOOLEAN, JSON, JSONB

### Helper Methods (O(1) categorization)

```go
// Fast token type classification (integer range checks, no string comparisons)
func (t TokenType) IsKeyword() bool {
    return t >= TokenRangeKeywordStart && t < TokenRangeKeywordEnd
}

func (t TokenType) IsOperator() bool {
    return t >= TokenRangeOperatorStart && t < TokenRangeOperatorEnd
}

func (t TokenType) IsLiteral() bool {
    return (t >= TokenRangeStringStart && t < TokenRangeStringEnd) ||
           t == TokenTypeNumber
}

func (t TokenType) IsDMLKeyword() bool {
    return t == TokenTypeSelect || t == TokenTypeInsert ||
           t == TokenTypeUpdate || t == TokenTypeDelete
}

func (t TokenType) IsDDLKeyword() bool {
    return t == TokenTypeCreate || t == TokenTypeAlter || t == TokenTypeDrop
}

func (t TokenType) IsJoinKeyword() bool {
    return t >= TokenTypeJoin && t <= TokenTypeUsing
}

func (t TokenType) IsWindowKeyword() bool {
    return t >= TokenTypeOver && t <= TokenTypeExclude
}

func (t TokenType) IsAggregateFunction() bool {
    return t >= TokenTypeCount && t <= TokenTypeMax
}

func (t TokenType) IsDataType() bool {
    return t >= TokenRangeDataTypeStart && t < TokenRangeDataTypeEnd
}

func (t TokenType) IsConstraint() bool {
    return t >= TokenTypePrimary && t <= TokenTypeNullable
}

func (t TokenType) IsSetOperation() bool {
    return t == TokenTypeUnion || t == TokenTypeExcept || t == TokenTypeIntersect
}
```

### Performance Benefits

1. **Fast Type Checking**: Integer comparisons instead of string matching
2. **O(1) Categorization**: Range checks for all categories
3. **Jump Table Optimization**: Compiler optimizes switch statements on integers
4. **Cache Friendly**: Integer comparisons have better cache locality
5. **Type Safety**: Compile-time type checking prevents errors

### PostgreSQL Extension Tokens

```go
// JSON/JSONB operators
TokenTypeArrow         // -> (field access, returns JSON)
TokenTypeLongArrow     // ->> (field access, returns text)
TokenTypeHashArrow     // #> (path access, returns JSON)
TokenTypeHashLongArrow // #>> (path access, returns text)
TokenTypeAtArrow       // @> (contains)
TokenTypeArrowAt       // <@ (contained by)
TokenTypeHashMinus     // #- (delete at path)
TokenTypeQuestionPipe  // ?| (key exists any)
TokenTypeQuestionAnd   // ?& (key exists all)

// Keywords
TokenTypeLateral       // LATERAL (correlated subquery in FROM)
TokenTypeFilter        // FILTER (conditional aggregation)
TokenTypeDistinct      // DISTINCT (with ON support)
```

## Component Architecture

### Tokenizer Component

The tokenizer is responsible for lexical analysis, converting raw SQL bytes into tokens.

```
┌──────────────────────────────────────┐
│           Tokenizer                   │
├──────────────────────────────────────┤
│  ┌──────────────────────────────┐    │
│  │    Input Buffer ([]byte)      │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    Scanner State Machine      │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    Token Recognition          │    │
│  │  - Keywords                   │    │
│  │  - Identifiers                │    │
│  │  - Literals                   │    │
│  │  - Operators                  │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    Position Tracking          │    │
│  │  - Line/Column                │    │
│  │  - Byte Offset                │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    Token Stream Output        │    │
│  └──────────────────────────────┘    │
└──────────────────────────────────────┘
```

**Key Components:**

1. **Scanner State Machine**
   - Handles character-by-character processing
   - Manages state transitions
   - Optimized fast paths for common tokens

2. **Token Recognition Engine**
   - Map-based keyword lookup (O(1))
   - Unicode-aware identifier processing
   - Multi-dialect operator support

3. **Position Tracker**
   - Maintains current position (line, column, byte offset)
   - Handles newline detection
   - Provides error location information

### Parser Component

The parser builds Abstract Syntax Trees from token streams.

```
┌──────────────────────────────────────┐
│            Parser                     │
├──────────────────────────────────────┤
│  ┌──────────────────────────────┐    │
│  │    Token Stream Input         │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    Recursive Descent Parser   │    │
│  │  - Statement Parser           │    │
│  │  - Expression Parser          │    │
│  │  - Clause Parser              │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    AST Node Construction      │    │
│  │  - Node Factory               │    │
│  │  - Type Validation            │    │
│  └──────────┬───────────────────┘    │
│             ▼                         │
│  ┌──────────────────────────────┐    │
│  │    AST Output                 │    │
│  └──────────────────────────────┘    │
└──────────────────────────────────────┘
```

**Parser Modular Architecture:**

The parser is organized into focused modules for maintainability:

```
pkg/sql/parser/
├── parser.go          # Core parser, entry points, and utilities
├── select.go          # SELECT statement parsing
├── dml.go             # INSERT, UPDATE, DELETE, MERGE parsing
├── cte.go             # Common Table Expressions (WITH clause)
├── expressions.go     # Expression parsing (BETWEEN, IN, LIKE, etc.)
├── window.go          # Window functions (OVER, PARTITION BY)
├── grouping.go        # GROUPING SETS, ROLLUP, CUBE
├── alter.go           # ALTER TABLE statements
├── ddl.go             # DDL statements (CREATE, DROP, REFRESH, TRUNCATE)
└── token_conversion.go # Internal token conversion (unexported)
```

**Statement Parsing Methods:**

The parser supports 14 SQL statement types via these entry points:

```
parseStatement()  # Fast ModelType (int) dispatch with O(1) switching
├── parseWithStatement()              # WITH (CTEs)
├── parseSelectWithSetOperations()    # SELECT + UNION/EXCEPT/INTERSECT
├── parseInsertStatement()            # INSERT (with RETURNING)
├── parseUpdateStatement()            # UPDATE (with RETURNING)
├── parseDeleteStatement()            # DELETE (with RETURNING)
├── parseMergeStatement()             # MERGE
├── parseCreateStatement()            # CREATE (TABLE, VIEW, MATERIALIZED VIEW, INDEX)
├── parseAlterTableStmt()             # ALTER TABLE
├── parseDropStatement()              # DROP
├── parseRefreshStatement()           # REFRESH MATERIALIZED VIEW
└── parseTruncateStatement()          # TRUNCATE
```

**PostgreSQL-Specific Features:**

```
parseSelectExpression()
├── parseDistinctOnClause()           # DISTINCT ON (col1, col2, ...)
└── parseLateralTableReference()      # LATERAL (subquery)

parseFunctionCall()
└── parseAggregateOrderBy()           # ORDER BY inside aggregates
    ├── STRING_AGG(expr, delim ORDER BY col)
    ├── ARRAY_AGG(expr ORDER BY col)
    └── JSON_AGG(expr ORDER BY col)

parseExpression()
├── parseJSONOperator()               # ->, ->>, #>, #>>, @>, <@, #-, ?, ?|, ?&
└── parseFilterClause()               # FILTER (WHERE condition)

parseReturningClause()                # RETURNING * | col1, col2 | expr AS alias
```

### AST Component

The Abstract Syntax Tree provides structured representation of SQL statements.

**Core Interfaces:**
- `Node`: Base interface for all AST nodes (TokenLiteral, Children methods)
- `Statement`: Extends Node for SQL statements
- `Expression`: Extends Node for SQL expressions

**Statement Types (14 total):**

```go
// DML Statements
SelectStatement             // SELECT with JOINs, window functions, CTEs
InsertStatement            // INSERT with multiple value sets
UpdateStatement            // UPDATE with WHERE clause
DeleteStatement            // DELETE with WHERE clause
MergeStatement             // MERGE with MATCHED/NOT MATCHED clauses
TruncateStatement          // TRUNCATE TABLE

// DDL Statements
CreateTableStatement       // CREATE TABLE with columns, constraints
CreateViewStatement        // CREATE VIEW
CreateMaterializedViewStatement  // CREATE MATERIALIZED VIEW
CreateIndexStatement       // CREATE INDEX
AlterTableStatement        // ALTER TABLE (add/drop columns, constraints)
AlterStatement             // Generic ALTER (roles, policies, etc.)
DropStatement              // DROP (tables, views, indexes)
RefreshMaterializedViewStatement // REFRESH MATERIALIZED VIEW

// Query Composition
WithClause                 // WITH (CTEs) - can contain any statement
SetOperation               // UNION/EXCEPT/INTERSECT
```

**Expression Types:**

```go
// Basic Expressions
Identifier                 // Table/column names
Literal                    // String, number, boolean literals
BinaryExpression          // a + b, a = b, etc.
UnaryExpression           // NOT, -x, etc.

// Complex Expressions
FunctionCall              // func(args) with optional OVER clause
WindowSpec                // Window function specification
BetweenExpression         // x BETWEEN a AND b
InExpression              // x IN (values) or x IN (subquery)
LikeExpression            // x LIKE pattern
IsNullExpression          // x IS NULL / IS NOT NULL
CaseExpression            // CASE WHEN ... THEN ... END

// Grouping
GroupingSet               // Individual grouping set
RollupGrouping            // ROLLUP(columns)
CubeGrouping              // CUBE(columns)
```

## Data Flow

### End-to-End Processing Pipeline

```
SQL Text ([]byte)
         │
         ▼
┌─────────────────────┐
│   Tokenizer         │ ← tokenizer.GetTokenizer()
├─────────────────────┤
│ Lexical Analysis    │
│ - Zero-copy ops     │
│ - Position tracking │
└──────────┬──────────┘
           │ []models.TokenWithSpan (with Location)
           ▼
┌─────────────────────┐
│  Token Converter    │
├─────────────────────┤
│ Models → AST tokens │
│ Position mapping    │
└──────────┬──────────┘
           │ []token.Token + positions
           ▼
┌─────────────────────┐
│      Parser         │ ← parser.GetParser()
├─────────────────────┤
│ Recursive Descent   │
│ AST Construction    │
└──────────┬──────────┘
           │ *ast.AST
           ▼
┌─────────────────────┐
│  Application Use    │
│ - Validation        │
│ - Transformation    │
│ - Code Generation   │
└──────────┬──────────┘
           │
           ▼
    Return to Pools
    (PutTokenizer, PutParser, ReleaseAST)
```

### Token Flow Example

```go
// 1. Input SQL
sql := "SELECT * FROM users"

// 2. Tokenization (pkg/sql/tokenizer)
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)

tokens, err := tkz.Tokenize([]byte(sql))
// Returns: []models.TokenWithSpan with position info
// [{Token: SELECT, Start: {Line:1, Col:1}, End: {Line:1, Col:6}}, ...]

// 3. Token conversion (pkg/sql/parser/token_conversion.go)
p := parser.NewParser()
defer p.Release()
// Returns: []token.Token for parser consumption

// 4. Parsing (pkg/sql/parser)
p := parser.GetParser()
defer parser.PutParser(p)

ast, err := p.ParseFromModelTokens(tokens)
// Returns: *ast.AST containing statements

// 5. Access parsed structure
selectStmt := ast.Statements[0].(*ast.SelectStatement)
// selectStmt.Columns contains parsed column expressions
// selectStmt.From contains table references
```

## Memory Management

### Object Pool Architecture

GoSQLX uses sync.Pool extensively for performance:

**Pooled Components:**

1. **Tokenizer Pool** (pkg/sql/tokenizer)
   - Pre-allocated token buffers
   - Reusable scanners
   - Access: `tokenizer.GetTokenizer()` / `tokenizer.PutTokenizer()`

2. **Parser Pool** (pkg/sql/parser)
   - Parser instances with state
   - Access: `parser.GetParser()` / `parser.PutParser()`

3. **AST Pool** (pkg/sql/ast)
   - AST container objects
   - Access: `ast.NewAST()` / `ast.ReleaseAST()`

**Critical Usage Pattern:**

```go
// CORRECT - Always use defer for cleanup
tkz := tokenizer.GetTokenizer()
defer tokenizer.PutTokenizer(tkz)  // MANDATORY

p := parser.GetParser()
defer parser.PutParser(p)           // MANDATORY

astObj := ast.NewAST()
defer ast.ReleaseAST(astObj)        // MANDATORY

// Use the objects...
```

**Performance Benefits:**
- Fewer allocations and less garbage collection work than creating objects for each query
- Zero race conditions (validated via race detector)

### Memory Optimization Strategies

1. **Zero-Copy Tokenization**
```go
// Tokens reference original input bytes
type Token struct {
    Type  TokenType
    Value string // Points to original input
}

// No copying during tokenization
func (t *Tokenizer) readIdentifier() Token {
    start := t.pos
    // Scan without copying
    for isIdentifierChar(t.peek()) {
        t.advance()
    }
    // Reference original bytes
    return Token{
        Type:  TokenTypeIdentifier,
        Value: string(t.input[start:t.pos]), // Single allocation
    }
}
```

2. **Buffer Reuse**
```go
type Tokenizer struct {
    // Reusable buffers
    buffer []byte
    tokens []TokenWithSpan
}

func (t *Tokenizer) Reset() {
    // Clear without deallocating
    t.buffer = t.buffer[:0]
    t.tokens = t.tokens[:0]
    t.pos = 0
}
```

3. **Capacity Pre-allocation**
```go
func ProcessLargeQuery(sql string) {
    estimatedTokens := len(sql) / 5 // Heuristic
    
    tokens := make([]Token, 0, estimatedTokens)
    // Avoids reallocation during append
}
```

## Concurrency Model

### Thread Safety

1. **Pool Operations**: Thread-safe via sync.Pool
2. **Tokenizer/Parser Instances**: Not thread-safe - use one per goroutine
3. **Tokens & AST**: Immutable after creation - safe for concurrent reads
4. **Metrics**: Atomic operations - safe for concurrent updates

### Concurrent Usage Pattern

```go
// Process multiple queries concurrently
func ProcessConcurrent(queries []string) []Result {
    results := make([]Result, len(queries))
    var wg sync.WaitGroup

    for i, sql := range queries {
        wg.Add(1)
        go func(idx int, query string) {
            defer wg.Done()

            // Each goroutine gets its own instances from pool
            tkz := tokenizer.GetTokenizer()
            defer tokenizer.PutTokenizer(tkz)

            p := parser.GetParser()
            defer parser.PutParser(p)

            tokens, _ := tkz.Tokenize([]byte(query))
            ast, _ := p.ParseFromModelTokens(tokens)

            results[idx] = Result{AST: ast}
        }(i, sql)
    }

    wg.Wait()
    return results
}
```

**Key Points:**
- Lock-free design: Each goroutine uses its own pooled instances
- Zero race conditions: Validated with 20,000+ concurrent operations
- Throughput: see the [benchmarks page](https://gosqlx.dev/benchmarks/) for measured figures

## Design Patterns

The codebase employs several design patterns for maintainability:

### 1. Object Pool Pattern
- **Purpose**: Reduce allocation overhead
- **Implementation**: sync.Pool for Tokenizer, Parser, AST
- **Benefit**: Fewer allocations per query

### 2. Visitor Pattern
- **Purpose**: AST traversal and transformation
- **Location**: `pkg/sql/ast/visitor.go`
- **Use Cases**: Query analysis, optimization, code generation

### 3. Recursive Descent
- **Purpose**: Predictive parsing with lookahead
- **Implementation**: Parser methods call each other recursively
- **Safety**: Max recursion depth limit (100) to prevent stack overflow

### 4. Multi-Dialect Strategy
- **Purpose**: Support multiple SQL dialects
- **Location**: `pkg/sql/keywords/`
- **Dialects**: PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery, Redshift, ClickHouse, DuckDB and generic SQL

## Performance Architecture

### Optimization Techniques

1. **Fast Path Token Recognition**
   - Single-character tokens: O(1) switch-case
   - Keywords: O(1) map lookup
   - Common patterns optimized first

2. **Zero-Copy Operations**
   - Tokenizer works on byte slices directly
   - Token values reference original input
   - No intermediate string allocations

3. **ModelType Fast Dispatch**
   - Parser uses integer token types for O(1) switching
   - Jump table compilation for statement routing
   - Avoids string comparisons in hot path

4. **Pre-allocation Strategies**
   - Estimate buffer sizes based on input length
   - Reuse slices with `slice[:0]` pattern
   - Pool warming for common object sizes

### Benchmarking

GoSQLX includes comprehensive benchmarks (6 benchmark files):
- Component-level: Tokenizer, Parser, AST operations
- Integration: Full pipeline end-to-end
- Memory profiling: Allocation tracking with `-benchmem`
- Concurrency: Race detection with `-race` flag

Run with: `go test -bench=. -benchmem ./pkg/...`

### Profile-Guided Optimisation (PGO)

The parser and tokenizer hot paths are many mid-size helpers (inlining cost
88-275, against the inliner's budget of 80) that only PGO's hot-call-site
budget inlines. The repository commits one merged CPU profile as two
identical real files, `cmd/gosqlx/default.pgo` and `cmd/gosqlx-mcp/default.pgo`
(module zips drop symlinks), so `go build`, the Dockerfile, the VS Code
extension build and `go install ...@version` apply it through `-pgo=auto`.

- **Where it applies:** the CLI and the MCP server (automatically), and the
  C-shared library behind the Python wheel (`pygosqlx-release.yml` passes
  `-pgo=$ROOT/cmd/gosqlx/default.pgo` explicitly). The playground WASM is
  built with `-pgo=off`: PGO adds 5.6% to its gzipped download.
  `scripts/perf/size-budget.sh --check` enforces both.
- **What it measures:** `go test` never applies `default.pgo`, so the perf
  gate and the library benchmarks are unaffected; an A/B of PGO builds the
  test binaries with `go test -c -pgo=<profile>`.
- **Refreshing:** `task pgo:refresh` (`scripts/perf/pgo-refresh.sh`) profiles
  the gated suite (ParseRW, LintRW, ScanSQLRW, ParseE2E, ParseFresh,
  TransformParse, Normalize, WASMBridge, ParseError) at `-cpu 1` with
  `GOGC=off` and the `scripts/perf/lib.sh` `GOMEMLIMIT`, from test binaries
  built with `-trimpath` (no developer or toolchain paths in the profile),
  and merges the profiles with
  `go tool pprof -proto -ignore='runtime.kevent|runtime.madvise'`. Run it on
  Linux through the `pgo-refresh` workflow, which opens a PR; refresh at each
  minor release. A narrow profile does not generalise (ParseE2E alone sped up
  ParseE2E but not the real-world buckets), and a stale one only loses speed:
  PGO changes inlining and devirtualisation, never behaviour.
  `cmd/gosqlx-mcp/pgo_profile_test.go` keeps the two copies identical and
  path-free.
- **Measured effect** (darwin/arm64, gated suite at `-cpu 1` with `GOGC=off`,
  10 interleaved runs): -6.0% geomean ns/op over 82 benchmarks (ParseE2E -3
  to -11%, ParseFresh -10 to -16%, Tokenize -11 to -13%, ParseRW -3 to -7%,
  LintRW -1 to -4%, ScanSQLRW -3 to -7%), and up to 14% fewer allocations on
  ParseRW and 5% fewer on LintRW, because inlined callees let more values stay
  on the stack. `cmd/perfdriver` e2e/join -10%. CLI and MCP binaries grow
  about 3%.
- **Stack cost:** PGO inlines hot callees into the recursive-descent
  functions, so their frames grow (`parseSelectStatement` 440 to 2392 bytes,
  `parseFromClause` 568 to 1688). In a PGO build about 96% of the real-world
  corpus, instead of 99.9%, parses inside the 16 KiB stack that
  `internal/stackgrow` reserves; the rest grows the stack once more on a
  fresh goroutine. `go test` never applies the profile, so the stack-budget
  tests keep checking the non-PGO layout.

### Garbage Collector Tuning (gosqlx-mcp)

A pooled parse allocates 0.4-5 KB against Go's 4 MB minimum heap, so a GC
cycle starts every few thousand parses. Each cycle costs mutator wall time
(write barriers, assists, sweeping, thread wake-ups) about ten times the GC
CPU it accounts for. The library cannot tune the collector for its callers,
and the CLI's runs are too short to gain, but the long-lived MCP server can:
when `GOGC` is unset it runs at `GOGC=400` (`debug.SetGCPercent`), and when
`GOMEMLIMIT` is unset and a cgroup v2 `memory.max` on the path from the
process's own cgroup (`/proc/self/cgroup`) up to the root holds a number it
sets a soft memory limit of 85% of the smallest one (`debug.SetMemoryLimit`), so the larger heap
goal cannot push a container into the OOM killer. The Dockerfile and
`render.yaml` state `GOGC=400` too. Operators override either variable; any
non-empty value is left to the Go runtime. Library packages and the CLI never
tune the collector.

**Calibration.** On a single vCPU every allocated byte costs about 0.4 ns of
wall time in GC work (`-cpu 1`, default GC: join 0.39 ns/B, complex 0.38,
ParseRW/postgresql 0.46, LintRW/postgresql 0.40). At `-cpu 4` it is about
0.05 ns/B, because a single-goroutine benchmark leaves the GC work to idle Ps.
So on single-vCPU deployments a B/op removed from the parser or the AST is
worth about 0.4 ns/op.

### Profiling on macOS

macOS delivers the profiling signal (`SIGPROF`) to arbitrary threads,
including threads parked in `kevent` or `madvise`. A default-GC CPU profile of
`BenchmarkParseE2E/join` at `-cpu 1` on darwin lists `runtime.kevent` at 75%
and `runtime.madvise` at 14% while `/usr/bin/time` reports 0.02 s of system
time in a 3.6 s run: those samples are not work, and GoSQLX frames are
underweighted. Therefore:

- Use darwin profiles for call-tree shape only. `scripts/perf/profile.sh`
  builds with `-trimpath` and on darwin drops those frames
  (`-ignore='runtime.kevent|runtime.madvise'`).
- Take GC and scheduler shares from `runtime/metrics` (`/cpu/classes/*`),
  `GODEBUG=gctrace=1` or `go tool trace`, not from a darwin profile.
- Treat Linux CI profiles (`perf-dispatch.yml` profile mode, `pgo-refresh.yml`)
  as the reference.
- Do not combine a CPU profile with a sub-KiB `-memprofilerate`: stack
  unwinding for the memory profile then dominates the CPU profile.

## Performance Monitoring

GoSQLX includes built-in metrics collection for production observability.

### Metrics Package (pkg/metrics)

The metrics package counts tokenizer operations, errors, timings and pool use with atomic counters. Collection is off until you call `metrics.Enable()`:

```go
metrics.Enable()

// ... process queries ...

stats := metrics.GetStats()
fmt.Printf("Tokenized %d queries, %d errors, average %v\n",
    stats.TokenizeOperations, stats.TokenizeErrors, stats.AverageTokenizeDuration)
```

### Security Scanning (pkg/sql/security)

Built-in SQL injection detection with severity classification:

```go
// Scan for security issues
result := security.NewScanner().ScanSQL(sql)
for _, finding := range result.Findings {
    fmt.Printf("Security: %s - %s (severity: %s)\n",
        finding.Pattern, finding.Description, finding.Severity)
}
```

### Query Monitoring (pkg/sql/monitor)

Track query patterns and performance characteristics:

```go
monitor.Enable()

start := time.Now()
_, err := gosqlx.Parse(sql)
monitor.RecordParserCall(time.Since(start), err)

summary := monitor.GetSummary()
fmt.Printf("Avg duration: %v, Error rate: %.2f%%\n",
    summary.AvgParserLatency, summary.ErrorRate)
```

## LSP Architecture

**Language Server Protocol (LSP) Implementation** provides real-time IDE integration for SQL editing.

### LSP Component Design

```
┌─────────────────────────────────────────────────────────────┐
│                     LSP Server (pkg/lsp)                     │
├─────────────────────────────────────────────────────────────┤
│  ┌────────────┐      ┌────────────┐      ┌──────────────┐  │
│  │  Server    │─────▶│  Handler   │─────▶│  Documents   │  │
│  │ (server.go)│      │(handler.go)│      │(documents.go)│  │
│  └────────────┘      └────────────┘      └──────────────┘  │
│        │                    │                     │          │
│        │                    │                     │          │
│   JSON-RPC 2.0        Request/Notify        Document        │
│   over stdio          Dispatcher            Manager         │
│        │                    │                     │          │
│        ▼                    ▼                     ▼          │
│  ┌──────────────────────────────────────────────────────┐  │
│  │              Protocol Types (protocol.go)             │  │
│  │  - Request/Response                                   │  │
│  │  - Diagnostics (errors with positions)                │  │
│  │  - Completion (keywords, functions, snippets)         │  │
│  │  - Hover (documentation)                              │  │
│  │  - Formatting (indent, keyword case)                  │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│              Core SQL Components (Tokenizer/Parser)          │
└─────────────────────────────────────────────────────────────┘
```

### LSP Server Component (server.go)

**Responsibilities:**
- JSON-RPC 2.0 message handling over stdio
- Content-Length header parsing
- Rate limiting (100 requests/second)
- Content size validation (10MB max per message, 5MB max per document)
- Concurrent request handling with write mutex
- Graceful shutdown on exit/shutdown requests

**Key Features:**
```go
type Server struct {
    reader    *bufio.Reader      // stdio reader
    writer    io.Writer           // stdio writer with mutex
    writeMu   sync.Mutex          // Thread-safe write
    documents *DocumentManager    // Open document tracking
    handler   *Handler            // Request dispatcher
    logger    *log.Logger         // Optional debug logging

    // Rate limiting (atomic counters)
    requestCount int64
    lastReset    time.Time
    rateMu       sync.Mutex
}
```

**Message Flow:**
1. Read Content-Length header from stdin
2. Read JSON-RPC message body
3. Unmarshal and validate JSON-RPC structure
4. Check rate limits (100 req/sec window)
5. Dispatch to handler based on method
6. Send response with Content-Length header
7. Log operations (if logger enabled)

### LSP Handler Component (handler.go)

**Responsibilities:**
- Request/notification routing to appropriate handlers
- SQL parsing and validation
- Keyword documentation lookup
- Code completion generation
- SQL formatting
- Diagnostic generation from parser errors

**Supported LSP Methods (13 requests + 7 notifications):**

**Requests (expect response):**
1. `initialize` - Server capabilities negotiation
2. `shutdown` - Graceful shutdown preparation
3. `textDocument/hover` - Keyword/function documentation (70+ keywords)
4. `textDocument/completion` - Autocomplete (100+ keywords, 23 snippets)
5. `textDocument/formatting` - SQL formatting with indent/case options
6. `textDocument/documentSymbol` - Statement outline for navigation
7. `textDocument/signatureHelp` - Function signature hints (15+ functions)
8. `textDocument/codeAction` - Quick fixes (add semicolon, uppercase keywords)
9. `textDocument/semanticTokens/full` - Syntax highlighting
10. `textDocument/definition` - Where a table, view, alias or common table expression is defined
11. `textDocument/references` - Every use of that name in the document
12. `textDocument/prepareRename` - The range a rename would change
13. `textDocument/rename` - Checked rename in the document

**Notifications (no response):**
1. `initialized` - Client initialization complete
2. `exit` - Server shutdown
3. `textDocument/didOpen` - Document opened in editor
4. `textDocument/didChange` - Document content changed (incremental sync)
5. `textDocument/didClose` - Document closed
6. `textDocument/didSave` - Document saved
7. `workspace/didChangeConfiguration` - Settings changed, such as the dialect

**Completion Features:**
- **Keywords**: 100+ SQL keywords (SELECT, FROM, WHERE, JOIN, etc.)
- **Functions**: Aggregate (COUNT, SUM), window (ROW_NUMBER, RANK), string (CONCAT, SUBSTRING)
- **Snippets**: 23 templates (SELECT statement, JOIN, CTE, window function, etc.)
- **Caching**: LRU cache (100 entry limit)

**Hover Documentation:**
- 70+ SQL keywords with descriptions
- Function signatures and usage examples
- PostgreSQL-specific features (LATERAL, DISTINCT ON, FILTER)

### Document Manager Component (documents.go)

**Responsibilities:**
- Track open SQL documents by URI
- Incremental document synchronization
- UTF-8 safe position handling
- Line splitting and caching for fast lookups

**Data Structures:**
```go
type Document struct {
    URI        string      // file:// URI
    LanguageID string      // "sql" language identifier
    Version    int         // Document version (increments on change)
    Content    string      // Full SQL content
    Lines      []string    // Cached line splits for position lookup
}

type DocumentManager struct {
    mu        sync.RWMutex              // Thread-safe access
    documents map[string]*Document      // URI → Document mapping
}
```

**Incremental Sync:**
- Supports range-based edits (efficient for large files)
- Full document sync fallback
- Position → offset conversion for UTF-8 safety
- Line boundary handling (preserves newlines)

**Thread Safety:**
- RWMutex for concurrent reads
- Copy-on-Get prevents race conditions
- Safe for multi-threaded LSP server

### LSP Performance Characteristics

1. **Rate Limiting**: 100 requests/second (DoS protection)
2. **Content Limits**: 10MB messages, 5MB documents (memory protection)
3. **Caching**: Keyword suggestions come from an LRU cache
4. **Incremental Sync**: Efficient updates for large SQL files
5. **UTF-8 Safe**: Rune-based position handling (international support)

### LSP Integration Example

```go
// Start LSP server via CLI
$ gosqlx lsp
$ gosqlx lsp --log /tmp/lsp.log  // With debug logging

// VSCode integration (.vscode/settings.json)
{
  "gosqlx.enable": true,
  "gosqlx.format.indentSize": 2,
  "gosqlx.format.uppercaseKeywords": true
}
```

## Linter Architecture

**SQL Linting Engine** provides style, safety and performance checking, with automatic fixing for the rules that support it, across 30 built-in rules (L001-L030).

### Linter Component Design

```
┌─────────────────────────────────────────────────────────────┐
│                    Linter (pkg/linter)                       │
├─────────────────────────────────────────────────────────────┤
│  ┌────────────┐      ┌────────────┐      ┌──────────────┐  │
│  │   Linter   │─────▶│   Rules    │─────▶│   Context    │  │
│  │(linter.go) │      │ (rule.go)  │      │(context.go)  │  │
│  └────────────┘      └────────────┘      └──────────────┘  │
│        │                    │                     │          │
│        │                    │                     │          │
│   File/Dir/String      Rule Interface       SQL + Tokens    │
│   Linting Engine       (Check/Fix)          + AST Context   │
│        │                    │                     │          │
│        ▼                    ▼                     ▼          │
│  ┌──────────────────────────────────────────────────────┐  │
│  │                30 Built-in Rules                      │  │
│  │  Whitespace (6): L001-L005, L010                      │  │
│  │  Style (3): L006, L008, L009                          │  │
│  │  Keywords (1): L007 (case consistency)                │  │
│  │  Safety (5): L011-L015                                │  │
│  │  Performance (8): L016-L023                           │  │
│  │  Naming (7): L024-L030                                │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│       Tokenizer → Parser → AST (best-effort parsing)        │
└─────────────────────────────────────────────────────────────┘
```

### Linter Engine (linter.go)

**Responsibilities:**
- File, directory, and string linting
- Rule orchestration and execution
- Violation aggregation and formatting
- Multi-file batch processing

**API:**
```go
type Linter struct {
    rules []Rule  // Configured linting rules
}

// Create linter with specific rules
l := linter.New(
    whitespace.NewTrailingWhitespaceRule(),
    keywords.NewKeywordCaseRule(keywords.CaseUpper),
    style.NewCommaPlacementRule(style.CommaTrailing),
)

// Lint operations
fileResult := l.LintFile("query.sql")
dirResult := l.LintDirectory("./sql", "*.sql")
stringResult := l.LintString(sqlContent, "inline.sql")
```

**Output:**
```go
type Result struct {
    Files           []FileResult  // Per-file results
    TotalFiles      int           // File count
    TotalViolations int           // Total violations across all files
}

type FileResult struct {
    Filename   string       // File path
    Violations []Violation  // All violations found
    Error      error        // Fatal error (if any)
}
```

### Rule Interface (rule.go)

**Design:**
```go
type Rule interface {
    ID() string                                    // L001, L002, etc.
    Name() string                                  // Human-readable name
    Description() string                           // What the rule checks
    Severity() Severity                            // error/warning/info
    Check(ctx *Context) ([]Violation, error)      // Find violations
    CanAutoFix() bool                              // Supports auto-fix?
    Fix(content string, v []Violation) (string, error)  // Apply fixes
}

type Violation struct {
    Rule       string          // Rule ID (e.g., "L001")
    RuleName   string          // Human-readable rule name
    Severity   Severity        // error/warning/info
    Message    string          // Violation description
    Location   models.Location // Line/column position
    Line       string          // Actual line content
    Suggestion string          // How to fix
    CanAutoFix bool            // Auto-fix available?
}
```

**BaseRule Helper:**
```go
type BaseRule struct {
    id, name, description string
    severity              Severity
    canAutoFix            bool
}

// Embed BaseRule to avoid boilerplate
type TrailingWhitespace struct {
    BaseRule
}
```

### Context (context.go)

**Linting Context:**
```go
type Context struct {
    SQL      string                    // Raw SQL content
    Filename string                    // Source filename
    Lines    []string                  // Line-by-line split
    Tokens   []models.TokenWithSpan    // Tokenizer output (optional)
    AST      *ast.AST                  // Parsed AST (optional)
    ParseErr error                     // Parser error (if any)
}

// Context builders
ctx := NewContext(sql, filename)
ctx.WithTokens(tokens)           // Add token stream
ctx.WithAST(astObj, parseErr)    // Add AST (best-effort)
```

**Best-Effort Parsing:**
- Tokenization always attempted
- Parsing attempted (failures don't stop linting)
- Token-only rules work without AST
- AST-aware rules skip on parse failure

### Built-in Rules (30 total)

The linter ships 30 rules (L001-L030). Each rule declares its ID, name, description, default severity and whether it supports auto-fix. The [Linting Rules reference](LINTING_RULES.md) documents every rule with examples.

| Category | Rules | Auto-fix |
|----------|-------|----------|
| Whitespace (6) | L001 Trailing Whitespace, L002 Mixed Indentation, L003 Consecutive Blank Lines, L004 Indentation Depth, L005 Long Lines, L010 Redundant Whitespace | L001, L002, L003, L010 |
| Style (3) | L006 Column Alignment, L008 Comma Placement, L009 Aliasing Consistency | L006, L008, L009 (with `as: explicit`) |
| Keywords (1) | L007 Keyword Case Consistency | L007 |
| Safety (5) | L011 Delete Without WHERE, L012 Update Without WHERE, L013 Drop Without IF EXISTS, L014 Truncate Table, L015 Select Into Outfile | none |
| Performance (8) | L016 Select Star, L017 Missing WHERE on Full Scan, L018 Leading Wildcard LIKE, L019 NOT IN With NULL Risk, L020 Correlated Subquery in SELECT, L021 OR Instead of IN, L022 Function on Indexed Column, L023 Implicit Cross Join | L021 |
| Naming (7) | L024 Table Alias Required, L025 Reserved Keyword Identifier, L026 Implicit Column List in INSERT, L027 UNION Instead of UNION ALL, L028 Missing ORDER BY with LIMIT, L029 Subquery Can Be JOIN, L030 Distinct on Many Columns | none |

Whitespace rules inspect the source text, while most safety, performance and naming rules walk the AST.

### Linter Usage Example

```bash
# The default profile runs L001-L010.
$ gosqlx lint query.sql
$ gosqlx lint --profile full query.sql  # Run L001-L030
$ gosqlx lint --auto-fix query.sql      # Apply available auto-fixes
$ gosqlx lint --max-length 120 *.sql    # Set the L005 line length
```

```go
// Library usage: all 30 rules
result, err := gosqlx.Lint("DELETE FROM users")
// result.Violations contains L011 (Delete Without WHERE)
```

### Linter Performance

1. **Best-Effort Parsing**: Token-only rules work without AST
2. **Object Pooling**: Reuses tokenizer/parser instances
3. **Parallel File Processing**: Multi-file linting uses goroutines
4. **Incremental Fixes**: Auto-fix applies changes in single pass

## Security Scanner Architecture

**SQL Injection Detection** provides comprehensive pattern-based and AST-based security analysis.

### Security Scanner Design

```
┌─────────────────────────────────────────────────────────────┐
│               Security Scanner (pkg/sql/security)            │
├─────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────────────┐ │
│  │                Scanner (scanner.go)                     │ │
│  ├────────────────────────────────────────────────────────┤ │
│  │  Pattern Detection (8 types):                          │ │
│  │  1. Tautologies (1=1, 'a'='a')                         │ │
│  │  2. Comment Bypasses (--, /**/, #)                     │ │
│  │  3. UNION-based (UNION SELECT, information_schema)     │ │
│  │  4. Stacked Queries (; DROP, ; DELETE)                 │ │
│  │  5. Time-based (SLEEP, WAITFOR, pg_sleep)              │ │
│  │  6. Out-of-band (xp_cmdshell, LOAD_FILE)               │ │
│  │  7. Dangerous Functions (EXEC, sp_executesql)          │ │
│  │  8. Boolean-based (conditional logic exploitation)     │ │
│  └────────────────────────────────────────────────────────┘ │
│                              │                               │
│                              ▼                               │
│  ┌────────────────────────────────────────────────────────┐ │
│  │          Detection Methods (dual-layer):                │ │
│  │  - Regex Pattern Matching (pre-compiled, sync.Once)    │ │
│  │  - AST Analysis (structure-aware detection)            │ │
│  └────────────────────────────────────────────────────────┘ │
│                              │                               │
│                              ▼                               │
│  ┌────────────────────────────────────────────────────────┐ │
│  │          Severity Classification:                       │ │
│  │  CRITICAL: Definite injection (OR 1=1 --)              │ │
│  │  HIGH: Likely injection (suspicious patterns)          │ │
│  │  MEDIUM: Potentially unsafe (needs review)             │ │
│  │  LOW: Informational findings                           │ │
│  └────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      AST (for structure analysis)            │
└─────────────────────────────────────────────────────────────┘
```

### Scanner Component (scanner.go)

**Responsibilities:**
- Pattern-based injection detection (8 pattern types)
- AST-based structure analysis
- Severity classification (4 levels)
- Pre-compiled regex patterns (performance optimization)

**API:**
```go
type Scanner struct {
    minSeverity Severity  // Filter findings by severity
}

// Create scanner
scanner := security.NewScanner()
scanner.SetMinSeverity(security.SeverityHigh)  // Filter to HIGH+

// Scan AST
results := scanner.Scan(astObj)
for _, finding := range results.Findings {
    fmt.Printf("[%s] %s at line %d: %s\n",
        finding.Severity, finding.Pattern, finding.Line, finding.Description)
}
```

**Output:**
```go
type ScanResult struct {
    Findings        []Finding  // All detected issues
    TotalCount      int
    CriticalCount   int        // Count by severity
    HighCount       int
    MediumCount     int
    LowCount        int
}

type Finding struct {
    Pattern     PatternType    // Injection pattern type
    Severity    Severity       // CRITICAL/HIGH/MEDIUM/LOW
    Description string         // Human-readable description
    Line        int            // Source line number
    Column      int            // Source column number
    Evidence    string         // Matched SQL fragment
    Suggestion  string         // How to fix
}
```

### Pattern Detection (8 types)

**1. Tautologies** (CRITICAL)
- Always-true conditions: `1=1`, `'a'='a'`, `1<2`
- Detection: AST-based literal comparison
- Example: `SELECT * FROM users WHERE 1=1 OR username='admin'`

**2. Comment Bypasses** (HIGH/MEDIUM)
- SQL comments to bypass validation: `--`, `/* */`, `#`
- Detection: Regex pattern matching
- Patterns: trailing comments, comment after quote, MySQL conditional comments
- Example: `SELECT * FROM users WHERE username='admin'--' AND password='x'`

**3. UNION-based Extraction** (HIGH)
- UNION SELECT for data exfiltration
- Detection: Regex + AST analysis
- Patterns: `UNION SELECT`, `information_schema` access
- Example: `SELECT * FROM users WHERE id=1 UNION SELECT password FROM admin_users`

**4. Stacked Queries** (CRITICAL)
- Multiple statements (destructive operations)
- Detection: Regex for semicolon + dangerous keywords
- Patterns: `; DROP`, `; DELETE`, `; UPDATE`, `; EXEC`
- Example: `SELECT * FROM users WHERE id=1; DROP TABLE users--`

**5. Time-based Blind** (HIGH)
- Timing attacks for blind injection
- Detection: Regex for sleep functions
- Functions: `SLEEP()`, `WAITFOR DELAY`, `pg_sleep()`, `BENCHMARK()`, `DBMS_LOCK.SLEEP()`
- Example: `SELECT * FROM users WHERE id=1 AND SLEEP(5)`

**6. Out-of-band** (CRITICAL)
- OS command execution, file access
- Detection: Regex for dangerous functions
- Functions: `xp_cmdshell`, `LOAD_FILE()`, `INTO OUTFILE`, `UTL_HTTP`, `DBMS_LDAP`
- Example: `SELECT * FROM users WHERE id=1 AND xp_cmdshell('whoami')`

**7. Dangerous Functions** (HIGH)
- Dynamic SQL execution risks
- Detection: Regex for exec functions
- Functions: `EXEC()`, `EXECUTE IMMEDIATE`, `sp_executesql`, `PREPARE ... FROM`
- Example: `EXEC('DROP TABLE ' + @tableName)`

**8. Boolean-based** (MEDIUM)
- Conditional logic exploitation
- Detection: AST-based conditional analysis
- Complex boolean expressions with suspicious patterns

### Pre-compiled Patterns (Performance)

**Optimization Strategy:**
```go
// Package-level pattern compilation (sync.Once)
var (
    compiledPatterns     map[PatternType][]*regexp.Regexp
    compiledPatternsOnce sync.Once
)

func initCompiledPatterns() {
    compiledPatternsOnce.Do(func() {
        compiledPatterns = make(map[PatternType][]*regexp.Regexp)
        // Time-based patterns
        compiledPatterns[PatternTimeBased] = []*regexp.Regexp{
            regexp.MustCompile(`(?i)\bSLEEP\s*\(`),
            regexp.MustCompile(`(?i)\bWAITFOR\s+DELAY\b`),
            // ... more patterns
        }
        // ... other pattern types
    })
}
```

**Benefits:**
- Patterns compiled once at package initialization
- Thread-safe via sync.Once
- Zero allocation per scan
- Regex engine optimizations applied once

### Dual-Layer Detection

**1. Regex Layer (Fast Path)**
- Pre-compiled patterns
- Quick elimination of safe queries
- Low false positive rate

**2. AST Layer (Deep Analysis)**
- Structure-aware detection
- Context-sensitive analysis
- Accurate tautology detection
- Boolean expression analysis

### Security Scanner Usage

```bash
# CLI usage
$ gosqlx analyze query.sql
$ gosqlx analyze --security query.sql     # only the security part
$ gosqlx lint --security query.sql        # style rules plus the security scanner

# Programmatic usage
scanner := security.NewScanner()
scanner.SetMinSeverity(security.SeverityHigh)
results := scanner.Scan(ast)

for _, finding := range results.Findings {
    log.Printf("[%s] %s: %s", finding.Severity, finding.Pattern, finding.Description)
}
```

### Integration with CLI

The security scanner integrates with the `analyze` command:
```bash
$ gosqlx analyze --security "SELECT * FROM users WHERE id = 1 OR 1=1"

Security Analysis:
   Score: 10/100
   Issues found:
   • [CRITICAL]
     OR condition with tautology detected (e.g., OR 1=1)
     → Review and sanitize input parameters
   ...
```

The CLI has no severity filter; use `scanner.SetMinSeverity` in Go code to filter by severity.

## Scalability Characteristics

The architecture supports high-throughput production workloads:

1. **Stateless Design**: Enables horizontal scaling across multiple instances
2. **Lock-Free Operations**: Each goroutine uses its own pooled instances
3. **Concurrent Safety**: Zero race conditions (validated with race detector)
4. **Memory Efficiency**: Object pooling reduces GC pressure
5. **Performance**: Measured figures with hardware and Go version are on the [benchmarks page](https://gosqlx.dev/benchmarks/)
6. **LSP Rate Limiting**: 100 req/sec prevents DoS attacks
7. **Atomic Metrics**: Lock-free counters for production observability

### Production Validation

This architecture has been validated for production use with comprehensive testing:
- **Concurrency**: 20,000+ concurrent operations (race detection)
- **Real-world SQL**: 115+ queries from production databases
- **Unicode Support**: 8 international languages (full UTF-8 compliance)
- **Load Testing**: Extended runs with stable memory profiles
- **LSP Stress**: 1000+ requests/min sustained (rate limited to 100/sec)
- **Security**: 50+ injection patterns tested across 8 attack categories

---

## MCP Architecture

The MCP server (`pkg/mcp/`) is a thin HTTP adapter with no business logic - every tool handler delegates to existing GoSQLX packages.

### Component Overview

```
cmd/gosqlx-mcp/main.go
  └─ LoadConfig() + New() + Start()
       └─ pkg/mcp.Server
            ├─ BearerAuthMiddleware (optional, wraps next http.Handler)
            └─ StreamableHTTPServer (mark3labs/mcp-go)
                 └─ 7 registered tool handlers
                      ├─ validate_sql    → pkg/gosqlx.Validate / ParseWithDialect
                      ├─ format_sql      → pkg/gosqlx.Format / FormatWithDialect
                      ├─ parse_sql       → pkg/gosqlx.Parse / ParseWithDialect
                      ├─ extract_metadata→ pkg/gosqlx.Parse / ParseWithDialect + ExtractMetadata
                      ├─ security_scan   → pkg/sql/security.NewScanner().ScanSQL
                      ├─ lint_sql        → pkg/linter.New(core or full) [+ SetDialect].LintString
                      └─ analyze_sql     → all 6 above in one call
```

### Tool → Package Mapping

| MCP Tool | Package | Key Functions |
|----------|---------|--------------|
| `validate_sql` | `pkg/gosqlx` | `Validate()`, `ParseWithDialect()` |
| `format_sql` | `pkg/gosqlx` | `Format()`, `FormatWithDialect()`, `FormatOptions{}` |
| `parse_sql` | `pkg/gosqlx` | `Parse()`, `ParseWithDialect()` |
| `extract_metadata` | `pkg/gosqlx` | `Parse()`, `ParseWithDialect()`, `ExtractMetadata()` |
| `security_scan` | `pkg/sql/security` | `NewScanner()`, `ScanSQL()` |
| `lint_sql` | `pkg/linter` | `New(rules...)`, `SetDialect()`, `LintString()` |
| `analyze_sql` | all above | runs them in sequence |

Every tool except `security_scan` takes an optional `dialect` argument, resolved by `keywords.ResolveDialect` (case-insensitive, aliases such as `mssql`, `tsql` and `pg` accepted); without it the generic pipeline runs.

### Concurrency

`analyze_sql` runs the six tools in sequence and parses the input once for validate, parse and metadata. Partial failures are surfaced under an `"errors"` key; successful results are always returned.
