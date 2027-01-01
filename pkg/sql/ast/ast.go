// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ast

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Node represents any node in the Abstract Syntax Tree.
//
// Node is the base interface that all AST nodes must implement. It provides
// two core methods for tree inspection and traversal:
//
//   - TokenLiteral(): Returns the literal token value that starts this node
//   - Children(): Returns all child nodes for tree traversal
//
// The Node interface enables the visitor pattern for AST traversal. Use the
// Walk() and Inspect() functions from visitor.go to traverse the tree.
//
// Children stored by value in a parent (TableReference, JoinClause,
// OrderByExpression, WindowSpec, WhenClause, UpdateExpression, ColumnDef and
// its constraints, SetClause, ...) are returned by Children() as pointers into
// the parent's storage rather than as fresh copies. Mutations through them
// change the AST, and they share the AST's lifetime: do not retain them after
// ast.ReleaseAST, just like every other child pointer.
//
// Example - Checking node type:
//
//	switch node := astNode.(type) {
//	case *SelectStatement:
//	    fmt.Println("Found SELECT statement")
//	case *BinaryExpression:
//	    fmt.Printf("Binary operator: %s\n", node.Operator)
//	}
type Node interface {
	TokenLiteral() string
	Children() []Node
}

// Statement represents a SQL statement node in the AST.
//
// Statement extends the Node interface and represents top-level SQL statements
// such as SELECT, INSERT, UPDATE, DELETE, CREATE TABLE, etc. Statements form
// the root nodes of the syntax tree.
//
// All statement types implement both Node and Statement interfaces. The
// statementNode() method is a marker method to distinguish statements from
// expressions at compile time.
//
// Supported Statement Types:
//   - DML: SelectStatement, InsertStatement, UpdateStatement, DeleteStatement
//   - DDL: CreateTableStatement, AlterTableStatement, DropStatement
//   - Advanced: MergeStatement, TruncateStatement, WithClause, SetOperation
//   - Views: CreateViewStatement, CreateMaterializedViewStatement
//
// Example - Type assertion:
//
//	if stmt, ok := node.(Statement); ok {
//	    fmt.Printf("Statement type: %s\n", stmt.TokenLiteral())
//	}
type Statement interface {
	Node
	statementNode()
}

// Expression represents a SQL expression node in the AST.
//
// Expression extends the Node interface and represents SQL expressions that
// can appear within statements, such as literals, identifiers, binary operations,
// function calls, subqueries, etc.
//
// All expression types implement both Node and Expression interfaces. The
// expressionNode() method is a marker method to distinguish expressions from
// statements at compile time.
//
// Supported Expression Types:
//   - Basic: Identifier, LiteralValue, AliasedExpression
//   - Operators: BinaryExpression, UnaryExpression, BetweenExpression, InExpression
//   - Functions: FunctionCall (with window function support)
//   - Subqueries: SubqueryExpression, ExistsExpression, AnyExpression, AllExpression
//   - Conditional: CaseExpression, CastExpression
//   - Grouping: RollupExpression, CubeExpression, GroupingSetsExpression
//
// Example - Building an expression:
//
//	// Build: column = 'value'
//	expr := &BinaryExpression{
//	    Left:     &Identifier{Name: "column"},
//	    Operator: "=",
//	    Right:    &LiteralValue{Value: "value", Type: "STRING"},
//	}
type Expression interface {
	Node
	expressionNode()
}

// Helper function to convert []Expression to []Node
func nodifyExpressions(exprs []Expression) []Node {
	nodes := make([]Node, len(exprs))
	for i, expr := range exprs {
		nodes[i] = expr
	}
	return nodes
}

// Identifier represents a column or table name
type Identifier struct {
	Name string
	// Table is the optional qualifier. For a multi-part reference it holds
	// every qualifier joined with dots, like TableReference.Name: "db.t" for
	// db.t.col and "c.s.t" for c.s.t.col. SQL() treats each dot as a part
	// separator, except one that the parser recorded as text of a quoted
	// qualifier ("a.b".col); see NameDots.
	Table string
	Pos   models.Location // Source position of this identifier (1-based line and column)
	// Quoted reports that Name was written as a double-quoted (delimited)
	// identifier. SQL() re-quotes it when Name is a reserved word ("select")
	// so it re-parses as a name; quotes needed for letter case ("Mixed") are
	// recorded in Quotes. It is set only for ANSI double quotes; QuoteStyle
	// records MySQL backticks and SQL Server brackets.
	Quoted bool
	// Quotes records which parts of the reference (part 0 is Name, part 1
	// the last qualifier part, ...) were delimited in the source and must
	// stay delimited, such as a name quoted for its letter case ("CreatedAt")
	// or a keyword ("table"); see NameQuote. Its style, when set, takes
	// precedence over QuoteStyle. It sits next to Quoted so the struct keeps
	// its size.
	Quotes NameQuote
	// Pseudo marks a dialect pseudo-column: the parser sets
	// PseudoColumnRownum on an unquoted, unqualified ROWNUM in the Oracle
	// dialect, where it numbers the result rows instead of naming a column.
	// It fits in the padding after Quotes, so the struct keeps its size.
	Pseudo PseudoColumn
	// dots marks the dots that are text of a delimited part (see NameDots);
	// it takes the last byte of that padding.
	dots NameDots
	// QuoteStyle is the opening delimiter the source used for the quoted
	// part(s) of the reference: '"', '`' (MySQL, MariaDB, ClickHouse) or
	// '[' (SQL Server), and zero when no part was delimited. A reserved
	// Name delimited in the source is re-quoted like a Quoted one, and SQL()
	// quotes with the same delimiters, so a MySQL `from` is not turned into
	// the string "from".
	QuoteStyle rune
}

func (i *Identifier) expressionNode()     {}
func (i Identifier) TokenLiteral() string { return i.Name }
func (i Identifier) Children() []Node     { return nil }

// LiteralValue represents a literal value in SQL
type LiteralValue struct {
	Value any
	Type  string // INTEGER, FLOAT, STRING, BOOLEAN, NULL, etc.
	// extras holds string introducer and escaping metadata. It is private so
	// prefix-free raw strings can safely share immutable metadata.
	extras *LiteralExtras
}

func (l *LiteralValue) expressionNode()     {}
func (l LiteralValue) TokenLiteral() string { return fmt.Sprintf("%v", l.Value) }
func (l LiteralValue) Children() []Node     { return nil }

// AST represents the root of the Abstract Syntax Tree produced by parsing one or
// more SQL statements.
//
// AST is obtained from the pool via NewAST and must be returned via ReleaseAST
// when the caller no longer needs it:
//
//	tree, err := p.ParseFromModelTokens(tokens)
//	if err != nil { return err }
//	defer ast.ReleaseAST(tree)
//
// The Statements slice contains one entry per SQL statement separated by
// semicolons. Comments captured during tokenization are preserved in Comments
// for formatters that wish to round-trip them.
//
// SQL() returns the canonical SQL string for all statements joined by ";\n".
// Span() returns the union of all statement spans for source-location tracking.
type AST struct {
	// UnicodeIdentifiers holds original PostgreSQL U& identifier spellings by
	// statement index. It is nil unless Unicode identifiers occur. Entries also
	// include ordinary name occurrences to distinguish equal decoded names.
	UnicodeIdentifiers map[int][]UnicodeIdentifierSpelling
	Statements         []Statement
	Comments           []models.Comment // Comments captured during tokenization, preserved during formatting
	// StatementStarts holds the source location of the first token of every
	// top-level statement the parser produced: StatementStarts[i] is where
	// Statements[i] begins (for a BatchSeparator, its GO keyword). The
	// locations are zero when the parser was given tokens without positions
	// (Parser.Parse). A tree built by hand may leave it nil; treat it as
	// absent unless len(StatementStarts) == len(Statements).
	StatementStarts []models.Location
	// StatementEnds holds the last token end of each statement, including an
	// optional semicolon but excluding SQL*Plus execute lines. Like Starts,
	// it is absent unless its length matches Statements.
	StatementEnds []models.Location
	// ExecuteSlash marks statements followed by an Oracle SQL*Plus / execute
	// line. It is parallel to Statements when present, nil otherwise, and
	// does not add statements or change their source starts.
	ExecuteSlash []bool
	// ExecuteSlashPositions holds the source positions of marked execute lines,
	// parallel to ExecuteSlash and nil for scripts without execute commands.
	ExecuteSlashPositions []models.Location

	// tail holds the per-tree data that ordinary parses leave unset: the
	// unterminated-statement marks, the lost-delimiter position and the
	// parser-built flag (see astTail). One pointer keeps AST in the 160-byte
	// size class.
	tail *astTail
}

// astTail is the rarely-set part of an AST. A parser-built tree without
// pooled nodes, marks or lost delimiter points at the shared, read-only
// parserBuiltTail; any write first gives the tree its own (writableTail).
// ReleaseAST resets an own tail in place, so a pooled AST allocates it at
// most once.
type astTail struct {
	// unterminated marks the indexes of the statements that the source did
	// not end with ";" although another statement follows (see
	// AST.IsUnterminated).
	unterminated StatementMarks
	// lostLine and lostCol hold the first position noted by
	// NoteLostNameDelimiter (zero line: none).
	lostLine uint32
	lostCol  uint16
	// noPooledDraws is set by the parser (through internal/astrelease) when
	// it built this tree and drew no node from the ast pools. ReleaseAST
	// then skips the release walk. It is never set on hand-built trees,
	// which keep the full walk, and ReleaseAST clears it before the
	// container is pooled.
	noPooledDraws bool
	postgresForms bool // PostgreSQL forms needing source-syntax checks before translation.
	sourceForms   bool // the same for forms of several dialects, which need no search of the text
}

// parserBuiltTail is the tail of a parser-built tree that drew no pooled
// node and has nothing else in its tail. It is shared and never written.
var parserBuiltTail = &astTail{noPooledDraws: true}

// writableTail returns the tree's own tail, allocating it (and copying the
// shared parser-built flag) on first use.
func (a *AST) writableTail() *astTail {
	switch a.tail {
	case nil:
		a.tail = &astTail{}
	case parserBuiltTail:
		a.tail = &astTail{noPooledDraws: true}
	}
	return a.tail
}

// noPooledDraws reports the parser-built flag (astTail.noPooledDraws).
func (a *AST) noPooledDraws() bool {
	return a.tail != nil && a.tail.noPooledDraws
}

// setNoPooledDraws sets the parser-built flag without allocating: a tree
// without its own tail points at parserBuiltTail or at nothing.
func (a *AST) setNoPooledDraws(v bool) {
	if a.tail == nil || a.tail == parserBuiltTail {
		if v {
			a.tail = parserBuiltTail
		} else {
			a.tail = nil
		}
		return
	}
	a.tail.noPooledDraws = v
}

// resetTail clears the tail for reuse from the pool, keeping an own tail
// allocated.
func (a *AST) resetTail() {
	if a.tail == parserBuiltTail {
		a.tail = nil
		return
	}
	if a.tail != nil {
		*a.tail = astTail{}
	}
}

// NoteLostNameDelimiter records that the tree holds a name whose delimiters
// must be kept but cannot be recorded in a NameQuote or a NameDots (a sixth part,
// a delimited part with too many dots, or one with a dot in a name that has no
// NameDots). Only the first position is kept. Formatters refuse such
// input (see LostNameDelimiter) instead of writing the name without them.
func (a *AST) NoteLostNameDelimiter(loc models.Location) {
	if a.tail != nil && a.tail.lostLine != 0 {
		return
	}
	t := a.writableTail()
	t.lostLine = uint32(min(max(loc.Line, 1), 1<<31-1)) // line 1 when the position is unknown
	t.lostCol = uint16(min(max(loc.Column, 0), 1<<16-1))
}

// LostNameDelimiter returns the first position noted by NoteLostNameDelimiter
// and true, or false when no such name occurs (every ordinary input).
func (a *AST) LostNameDelimiter() (models.Location, bool) {
	if a == nil || a.tail == nil || a.tail.lostLine == 0 {
		return models.Location{}, false
	}
	return models.Location{Line: int(a.tail.lostLine), Column: int(a.tail.lostCol)}, true
}

// MarkUnterminated marks statement i as one the source did not end with
// ";" although another statement follows (T-SQL and other scripts that
// separate statements by their first keyword). Formatters write no ";"
// after a marked statement, so the output keeps the source's statement
// separators. The parser never marks a SQL Server MERGE: SQL Server
// requires its ";". A negative index is ignored.
func (a *AST) MarkUnterminated(i int) {
	if i >= 0 {
		a.writableTail().unterminated.Mark(i)
	}
}

// IsUnterminated reports whether statement i is marked (MarkUnterminated).
func (a *AST) IsUnterminated(i int) bool {
	return a != nil && a.tail != nil && i < len(a.Statements) && a.tail.unterminated.Has(i)
}

// UnterminatedMarks returns the marks MarkUnterminated set; the empty set
// when every statement but the last ends with ";". The result shares
// storage with the tree: do not mark it.
func (a *AST) UnterminatedMarks() StatementMarks {
	if a == nil || a.tail == nil {
		return StatementMarks{}
	}
	return a.tail.unterminated
}

// HasUnterminated reports whether any statement is marked
// (MarkUnterminated).
func (a *AST) HasUnterminated() bool {
	return a != nil && a.tail != nil && a.tail.unterminated.Any()
}

// ClearUnterminated removes every mark MarkUnterminated set. It does not
// write the tail in place: a shallow copy of the tree (the formatter's
// render copy) shares it with the original, whose marks must stay.
func (a *AST) ClearUnterminated() {
	if a == nil || a.tail == nil || !a.tail.unterminated.Any() {
		return
	}
	t := *a.tail
	t.unterminated = StatementMarks{}
	switch t {
	case astTail{}:
		a.tail = nil
	case *parserBuiltTail:
		a.tail = parserBuiltTail
	default:
		a.tail = &t
	}
}

// UnicodeIdentifierSpelling pairs a decoded name with its source spelling.
// Empty Spelling denotes an ordinary name, preserved in occurrence order.
// Semantic name fields on individual AST nodes always remain decoded.
type UnicodeIdentifierSpelling struct {
	Name     string
	Spelling string
	// Quoted reports whether rendering retains double quotes. It prevents
	// lower-case syntax words from matching a decoded reserved identifier.
	Quoted bool
}

// TokenLiteral implements Node. Returns an empty string - the AST root has no
// representative keyword.
func (a AST) TokenLiteral() string { return "" }

// Children implements Node and returns all top-level statements as a slice of Node.
func (a AST) Children() []Node {
	children := make([]Node, len(a.Statements))
	for i, stmt := range a.Statements {
		children[i] = stmt
	}
	return children
}

// HasUnsupportedStatements returns true if the AST contains any
// UnsupportedStatement nodes — statements the parser consumed but
// could not fully model.
func (a AST) HasUnsupportedStatements() bool {
	for _, stmt := range a.Statements {
		if _, ok := stmt.(*UnsupportedStatement); ok {
			return true
		}
	}
	return false
}
