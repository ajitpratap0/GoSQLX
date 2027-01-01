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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// QueryExpression is a Statement that can appear as the source of INSERT ... SELECT.
// SELECT, TABLE, set operations and parenthesized queries implement it.
type QueryExpression interface {
	Statement
	queryExpressionNode()
}

// SetOperation represents set operations (UNION, EXCEPT, INTERSECT) between two statements.
// It supports the ALL modifier (e.g., UNION ALL) and proper left-associative parsing.
// Phase 2 Complete: Full parser support with left-associative precedence.
//
// LeftParenthesized and RightParenthesized record that an operand was written
// in its own parentheses, as in (SELECT 1) UNION (SELECT 2). Renderers emit
// those parentheses because they can change the meaning: A EXCEPT (B UNION C)
// groups differently from A EXCEPT B UNION C, and in
// A UNION (B ORDER BY x LIMIT n) the ORDER BY/LIMIT applies to B only.
// Renderers also parenthesize an operand that is itself a *SetOperation
// whenever standard precedence (INTERSECT binds tighter than UNION and
// EXCEPT) would otherwise regroup it; see SetOperandNeedsParens.
//
// The parser applies that precedence, so A UNION B INTERSECT C is
// A UNION (B INTERSECT C) with the INTERSECT in Right. SQLite and Oracle
// give all set operators equal precedence and build a left-deep tree.
type SetOperation struct {
	Left     Statement
	Operator string // UNION, EXCEPT, INTERSECT
	Right    Statement
	All      bool // UNION ALL vs UNION
	// LeftParenthesized reports that Left was written as "(query)".
	LeftParenthesized bool
	// LeftWithHoisted reports that the WITH clause of Left's first SELECT was
	// written before the parenthesized Left ("WITH c AS (...) (A UNION B)
	// INTERSECT C"), so it scopes over the whole set operation; see
	// HoistLeadingWith.
	LeftWithHoisted bool
	// RightParenthesized reports that Right was written as "(query)".
	RightParenthesized bool
	// WithBeforeParens belongs to Parens below. It and the two flags after
	// it sit here so that they share a word with the ones above.
	WithBeforeParens bool `astjson:"after=OuterParens"`
	// Distinct reports an explicit DISTINCT quantifier (UNION DISTINCT,
	// INTERSECT DISTINCT). It means the same as no quantifier.
	Distinct bool `astjson:"after=WithBeforeParens"`
	// Minus reports that an EXCEPT was written with the Oracle / Snowflake
	// synonym MINUS. Operator is still EXCEPT; renderers write MINUS unless
	// the target dialect is known not to accept it.
	Minus bool `astjson:"after=Distinct"`
	// Pos is the source position of the set operator keyword (UNION, EXCEPT,
	// INTERSECT, MINUS), 1-based line and column.
	Pos models.Location
	// Tail holds an ORDER BY / LIMIT / OFFSET / FETCH that follows the whole
	// operation when it cannot be stored on the last SELECT (see QueryTail);
	// nil otherwise.
	Tail *QueryTail
	// Parens counts the parentheses written around the whole operation
	// without its Tail, as in "(A UNION B) ORDER BY x"; OuterParens counts
	// those written around the operation together with its Tail, as in
	// "((A UNION B) ORDER BY x)". WithBeforeParens reports that the WITH
	// clause of the first SELECT was written before them ("WITH c AS (...)
	// (A UNION B) ORDER BY x"). Renderers write them back for the source
	// dialect; ClearSourceSpellings resets them. Parentheses around an
	// operand are recorded in LeftParenthesized / RightParenthesized of the
	// enclosing operation instead. The counts are int32 so that they share
	// a word and SetOperation keeps its size class.
	Parens, OuterParens int32
	// ColumnMatch says that the operands' columns are matched by name
	// (BY NAME, CORRESPONDING) and how; nil when they are matched by
	// position.
	ColumnMatch *SetColumnMatch
}

func (s *SetOperation) statementNode()       {}
func (s *SetOperation) queryExpressionNode() {}
func (s SetOperation) TokenLiteral() string  { return s.Operator }
func (s SetOperation) Children() []Node {
	var nodes []Node
	if s.Left != nil {
		nodes = append(nodes, s.Left)
	}
	if s.Right != nil {
		nodes = append(nodes, s.Right)
	}
	if s.ColumnMatch != nil {
		nodes = append(nodes, s.ColumnMatch)
	}
	if s.Tail != nil {
		nodes = append(nodes, s.Tail)
	}
	return nodes
}

// SelectStatement represents a SELECT SQL statement with full SQL-99/SQL:2003 support.
//
// SelectStatement is the primary query statement type supporting:
//   - CTEs (WITH clause)
//   - DISTINCT and DISTINCT ON (PostgreSQL)
//   - Multiple FROM tables and subqueries
//   - All JOIN types with LATERAL support
//   - WHERE, GROUP BY, HAVING, ORDER BY clauses
//   - Window functions with PARTITION BY and frame specifications
//   - LIMIT/OFFSET and SQL-99 FETCH clause
//
// Fields:
//   - With: WITH clause for Common Table Expressions (CTEs)
//   - Distinct: DISTINCT keyword for duplicate elimination
//   - DistinctOnColumns: DISTINCT ON (expr, ...) for PostgreSQL (v1.6.0)
//   - Columns: SELECT list expressions (columns, *, functions, etc.)
//   - From: FROM clause table references (tables, subqueries, LATERAL)
//   - TableName: Table name for simple queries (pool optimization)
//   - Joins: JOIN clauses (INNER, LEFT, RIGHT, FULL, CROSS, NATURAL)
//   - Where: WHERE clause filter condition
//   - GroupBy: GROUP BY expressions (including ROLLUP, CUBE, GROUPING SETS)
//   - Having: HAVING clause filter condition
//   - Windows: Window specifications (WINDOW clause)
//   - OrderBy: ORDER BY expressions with NULLS FIRST/LAST
//   - Limit: LIMIT clause (number of rows)
//   - Offset: OFFSET clause (skip rows)
//   - Fetch: SQL-99 FETCH FIRST/NEXT clause (v1.6.0)
//
// Example - Basic SELECT:
//
//	SelectStatement{
//	    Columns: []Expression{&Identifier{Name: "id"}, &Identifier{Name: "name"}},
//	    From:    []TableReference{{Name: "users"}},
//	    Where:   &BinaryExpression{...},
//	}
//	// SQL: SELECT id, name FROM users WHERE ...
//
// Example - DISTINCT ON (PostgreSQL v1.6.0):
//
//	SelectStatement{
//	    DistinctOnColumns: []Expression{&Identifier{Name: "dept_id"}},
//	    Columns:           []Expression{&Identifier{Name: "dept_id"}, &Identifier{Name: "name"}},
//	    From:              []TableReference{{Name: "employees"}},
//	}
//	// SQL: SELECT DISTINCT ON (dept_id) dept_id, name FROM employees
//
// Example - Window function with FETCH (v1.6.0):
//
//	SelectStatement{
//	    Columns: []Expression{
//	        &FunctionCall{
//	            Name: "ROW_NUMBER",
//	            Over: &WindowSpec{
//	                OrderBy: []OrderByExpression{{Expression: &Identifier{Name: "salary"}, Ascending: false}},
//	            },
//	        },
//	    },
//	    From:  []TableReference{{Name: "employees"}},
//	    Fetch: &FetchClause{FetchValue: ptrInt64(10), FetchType: "FIRST"},
//	}
//	// SQL: SELECT ROW_NUMBER() OVER (ORDER BY salary DESC) FROM employees FETCH FIRST 10 ROWS ONLY
//
// New in v1.6.0:
//   - DistinctOnColumns for PostgreSQL DISTINCT ON
//   - Fetch for SQL-99 FETCH FIRST/NEXT clause
//   - Enhanced LATERAL JOIN support via TableReference.Lateral
//   - FILTER clause support via FunctionCall.Filter
type SelectStatement struct {
	With     *WithClause
	Distinct bool
	// FromFirst reports a FROM clause written before SELECT (ClickHouse
	// FROM t SELECT a). Renderers write it there for the source dialect;
	// ClearSourceSpellings resets it. It takes the padding after Distinct.
	FromFirst         bool         `astjson:"after=TableName"`
	Privacy           PrivacyMode  `astjson:"after=FromFirst"` // BigQuery SELECT WITH mode, in padding
	DistinctOnColumns []Expression // PostgreSQL DISTINCT ON (expr, ...) clause
	Top               *TopClause   // SQL Server TOP N [PERCENT] clause
	Columns           []Expression
	From              []TableReference
	TableName         string // Added for pool operations
	Joins             []JoinClause
	ArrayJoin         *ArrayJoinClause // ClickHouse ARRAY JOIN / LEFT ARRAY JOIN clause
	PrewhereClause    Expression       // ClickHouse PREWHERE clause (applied before WHERE, before reading data)
	Sample            *SampleClause    // ClickHouse SAMPLE clause (comes after FROM/FINAL, before PREWHERE)
	Where             Expression
	GroupBy           []Expression
	Having            Expression
	Qualify           Expression // Snowflake / BigQuery QUALIFY clause (filters after window functions)
	// StartWith is the optional seed condition for CONNECT BY (MariaDB 10.2+).
	// Example: START WITH parent_id IS NULL
	StartWith Expression // MariaDB hierarchical query seed
	// ConnectBy holds the hierarchy traversal condition (MariaDB 10.2+).
	// Example: CONNECT BY PRIOR id = parent_id
	ConnectBy *ConnectByClause // MariaDB hierarchical query
	Windows   []WindowSpec
	OrderBy   []OrderByExpression
	Limit     *int
	Offset    *int
	Fetch     *FetchClause   // SQL-99 FETCH FIRST/NEXT clause (F861, F862)
	For       *ForClause     // Row-level locking clause (SQL:2003, PostgreSQL, MySQL)
	Settings  []QuerySetting // ClickHouse SETTINGS or BigQuery privacy OPTIONS
	// Pos is the 1-based source position of the SELECT keyword, also when
	// the query is parenthesised or nested (a subquery, CTE body, set
	// operation operand, INSERT ... (SELECT ...), CREATE VIEW ... AS
	// (SELECT ...)); where the "(" position is kept, an enclosing node such
	// as SubqueryExpression records it. The one exception is a SELECT that
	// is a whole top-level statement in parentheses, such as "(SELECT 1)",
	// "(SELECT 1) ORDER BY 1" or "(WITH c AS (...) SELECT ...)", with no set
	// operator after it: no enclosing node exists there, so Pos is the "("
	// where the statement starts (the outermost one for "((SELECT 1))").
	// After an unparenthesised leading WITH clause, Pos is the SELECT
	// keyword that follows the clause, not WITH.
	Pos models.Location

	// Extras holds the rarer dialect-specific clauses (select modifiers,
	// INTO, INTERPOLATE, LIMIT BY, FOR JSON/XML, OPTION hints, FORMAT); nil
	// when the statement has none of them. See SelectExtras.
	Extras *SelectExtras
}

func (s *SelectStatement) statementNode()       {}
func (s *SelectStatement) queryExpressionNode() {}
func (s SelectStatement) TokenLiteral() string  { return "SELECT" }

// Children returns the statement's child nodes in source order. The slice is
// sized up front, and value-typed children (From, Joins, Windows, OrderBy) are
// returned as pointers into this statement's slices: the receiver is a copy,
// but its slice headers share the parser-owned backing arrays, so mutations
// through these pointers reach the AST and nothing is heap-copied (#557).
func (s SelectStatement) Children() []Node {
	n := len(s.DistinctOnColumns) + len(s.Columns) + len(s.From) + len(s.Joins) +
		len(s.GroupBy) + len(s.Windows) + len(s.OrderBy)
	if s.With != nil {
		n++
	}
	if s.Sample != nil {
		n++
	}
	if s.PrewhereClause != nil {
		n++
	}
	if s.Where != nil {
		n++
	}
	if s.Having != nil {
		n++
	}
	if s.Qualify != nil {
		n++
	}
	if s.Fetch != nil {
		n++
	}
	if s.For != nil {
		n++
	}
	if s.StartWith != nil {
		n++
	}
	if s.ConnectBy != nil {
		n++
	}
	n += len(s.Settings)
	children := make([]Node, 0, n)
	if s.With != nil {
		children = append(children, s.With)
	}
	if s.Privacy != NoPrivacyMode {
		children = appendSettingValues(children, s.Settings)
	}
	if s.Top != nil {
		children = append(children, s.Top)
	}
	for _, e := range s.DistinctOnColumns {
		children = append(children, e)
	}
	for _, e := range s.Columns {
		children = append(children, e)
	}
	for i := range s.From {
		children = append(children, &s.From[i])
	}
	if arrays := s.extrasRO().InterleavedArrayJoins(); len(arrays) > 0 {
		children = s.appendInterleavedJoinChildren(children, arrays)
	} else {
		for i := range s.Joins {
			children = append(children, &s.Joins[i])
		}
	}
	children = appendArrayJoinChildren(children, s.ArrayJoin)
	if s.Sample != nil {
		children = append(children, s.Sample)
	}
	if s.PrewhereClause != nil {
		children = append(children, s.PrewhereClause)
	}
	if s.Where != nil {
		children = append(children, s.Where)
	}
	if s.StartWith != nil {
		children = append(children, s.StartWith)
	}
	if s.ConnectBy != nil {
		children = append(children, s.ConnectBy)
	}
	for _, e := range s.GroupBy {
		children = append(children, e)
	}
	if s.Having != nil {
		children = append(children, s.Having)
	}
	if s.Qualify != nil {
		children = append(children, s.Qualify)
	}
	for i := range s.Windows {
		children = append(children, &s.Windows[i])
	}
	for i := range s.OrderBy {
		children = append(children, &s.OrderBy[i])
	}
	if s.Fetch != nil {
		children = append(children, s.Fetch)
	}
	if s.For != nil {
		children = append(children, s.For)
	}
	if s.Privacy == NoPrivacyMode {
		children = appendSettingValues(children, s.Settings)
	}
	return s.appendSelectExtChildren(children)
}

func appendSettingValues(nodes []Node, settings []QuerySetting) []Node {
	for i := range settings {
		nodes = appendExprChild(nodes, settings[i].Value)
	}
	return nodes
}

// InsertStatement represents an INSERT SQL statement
type InsertStatement struct {
	With           *WithClause
	TableName      string
	Columns        []Expression
	Output         []Expression    // SQL Server OUTPUT clause columns
	Values         [][]Expression  // Multi-row support: each inner slice is one row of values
	Query          QueryExpression // For INSERT ... SELECT (SelectStatement or SetOperation)
	Returning      []Expression
	OnConflict     *OnConflict
	OnDuplicateKey *UpsertClause   // MySQL: ON DUPLICATE KEY UPDATE
	Pos            models.Location // Source position of the INSERT keyword (1-based line and column)
	// DefaultValues marks INSERT INTO t DEFAULT VALUES (no Columns, Values or Query).
	DefaultValues bool
	// SetSyntax marks the MySQL/MariaDB INSERT INTO t SET col = expr, ... form.
	// The assignments are stored as Columns plus a single Values row
	// (Columns[i] = Values[0][i]); renderers emit SET when the shapes match.
	SetSyntax bool
	// EmptyColumnList reports an empty column list, INSERT INTO t ()
	// VALUES () (MySQL, MariaDB), written back that way.
	EmptyColumnList bool
	// Extras holds the dialect-specific INSERT clauses
	// (modifiers, OVERRIDING, row alias, OUTPUT INTO, RETURNING INTO,
	// ClickHouse SETTINGS / FUNCTION / FORMAT, Oracle INSERT ALL/FIRST).
	Extras *InsertDialectFields
}

func (i *InsertStatement) statementNode()      {}
func (i InsertStatement) TokenLiteral() string { return "INSERT" }

func (i InsertStatement) Children() []Node {
	n := len(i.Columns) + len(i.Output) + len(i.Returning)
	for _, row := range i.Values {
		n += len(row)
	}
	if i.With != nil {
		n++
	}
	if i.Query != nil {
		n++
	}
	if i.OnConflict != nil {
		n++
	}
	if i.OnDuplicateKey != nil {
		n++
	}
	children := make([]Node, 0, n)
	if i.With != nil {
		children = append(children, i.With)
	}
	for _, e := range i.Columns {
		children = append(children, e)
	}
	for _, e := range i.Output {
		children = append(children, e)
	}
	// Flatten multi-row values for Children()
	for _, row := range i.Values {
		for _, e := range row {
			children = append(children, e)
		}
	}
	if i.Query != nil {
		children = append(children, i.Query)
	}
	for _, e := range i.Returning {
		children = append(children, e)
	}
	if i.OnConflict != nil {
		children = append(children, i.OnConflict)
	}
	if i.OnDuplicateKey != nil {
		children = append(children, i.OnDuplicateKey)
	}
	return i.extrasRO().insertDialectChildren(children)
}

// Values represents VALUES clause
type Values struct {
	Rows [][]Expression
	// With scopes a leading WITH clause over this PostgreSQL VALUES query.
	With *WithClause
	// RowConstructor reports the MySQL form VALUES ROW(1, 2), ROW(3, 4),
	// used when VALUES is a query (derived table, set operand, CTE body).
	RowConstructor bool
	// Tail is the ORDER BY / LIMIT / OFFSET / FETCH written after a
	// stand-alone or parenthesized VALUES query: VALUES (1), (2) ORDER BY 1
	// DESC LIMIT 1. It is nil for a VALUES operand of a set operation, whose
	// tail belongs to the whole operation (SetOperation.Tail).
	Tail *QueryTail
}

func (v *Values) statementNode()      {}
func (v Values) TokenLiteral() string { return "VALUES" }
func (v Values) Children() []Node {
	children := make([]Node, 0)
	if v.With != nil {
		children = append(children, v.With)
	}
	for _, row := range v.Rows {
		children = append(children, nodifyExpressions(row)...)
	}
	if v.Tail != nil {
		children = append(children, v.Tail)
	}
	return children
}

// UpdateStatement represents an UPDATE SQL statement
type UpdateStatement struct {
	With        *WithClause
	TableName   string
	Alias       string
	Assignments []UpdateExpression // SET clause assignments
	From        []TableReference
	Where       Expression
	Returning   []Expression
	Pos         models.Location // Source position of the UPDATE keyword (1-based line and column)
	// TableNameQuote and AliasQuote record the delimiters of TableName and
	// Alias when they must be kept (see NameQuote).
	TableNameQuote NameQuote
	tableNameDots  NameDots
	AliasQuote     NameQuote
	// Extras holds modifiers, TOP, ONLY, extra targets, joins, OUTPUT,
	// ORDER BY, LIMIT and RETURNING INTO; nil when the statement has none
	// of them. See DMLTargetFields.
	Extras *DMLTargetFields
}

// GetUpdates returns Assignments for backward compatibility.
//
// Deprecated: Use Assignments directly instead.
func (u *UpdateStatement) GetUpdates() []UpdateExpression {
	return u.Assignments
}

func (u *UpdateStatement) statementNode()      {}
func (u UpdateStatement) TokenLiteral() string { return "UPDATE" }

func (u UpdateStatement) Children() []Node {
	children := make([]Node, 0)
	if u.With != nil {
		children = append(children, u.With)
	}
	for i := range u.Assignments {
		children = append(children, &u.Assignments[i])
	}
	for i := range u.From {
		children = append(children, &u.From[i])
	}
	if u.Where != nil {
		children = append(children, u.Where)
	}
	children = append(children, nodifyExpressions(u.Returning)...)
	if u.Extras == nil {
		return children
	}
	return u.Extras.dmlTargetChildren(children)
}

// CreateTableStatement represents a CREATE TABLE statement
type CreateTableStatement struct {
	IfNotExists  bool
	Temporary    bool
	Name         string
	Columns      []ColumnDef
	Constraints  []TableConstraint
	Inherits     []string
	PartitionBy  *PartitionBy
	Partitions   []PartitionDefinition // Individual partition definitions
	Options      []TableOption
	WithoutRowID bool // SQLite: CREATE TABLE ... WITHOUT ROWID

	// WithSystemVersioning enables system-versioned temporal history (MariaDB 10.3.4+).
	// Example: CREATE TABLE t (...) WITH SYSTEM VERSIONING
	WithSystemVersioning bool

	// PeriodDefinitions holds PERIOD FOR clauses for application-time or system-time periods.
	// Example: PERIOD FOR app_time (start_col, end_col)
	PeriodDefinitions []*PeriodDefinition

	// CreateTableExtras holds AS query, LIKE, CLONE, PARTITION OF, the
	// table kind and ClickHouse engine clauses (see ddl_objects.go).
	CreateTableExtras
	// NameQuote records the delimiters of Name when they must be kept
	// (see NameQuote).
	NameQuote NameQuote
	nameDots  NameDots
}

func (c *CreateTableStatement) statementNode()      {}
func (c CreateTableStatement) TokenLiteral() string { return "CREATE TABLE" }
func (c CreateTableStatement) Children() []Node {
	children := make([]Node, 0)
	for i := range c.Columns {
		children = append(children, &c.Columns[i])
	}
	for i := range c.Constraints {
		children = append(children, &c.Constraints[i])
	}
	if c.PartitionBy != nil {
		children = append(children, c.PartitionBy)
	}
	for i := range c.Partitions {
		children = append(children, &c.Partitions[i])
	}
	if c.AsQuery != nil {
		children = append(children, c.AsQuery)
	}
	for _, pd := range c.PeriodDefinitions {
		if pd == nil {
			continue
		}
		for _, id := range []*Identifier{pd.Name, pd.StartCol, pd.EndCol} {
			if id != nil {
				children = append(children, id)
			}
		}
	}
	children = appendTableOptionChildren(children, c.Options)
	if c.RowAccess != nil {
		children = append(children, c.RowAccess)
	}
	if c.Tags != nil {
		children = append(children, c.Tags)
	}
	return c.CreateTableExtras.appendChildren(children)
}

// DeleteStatement represents a DELETE SQL statement
type DeleteStatement struct {
	With      *WithClause
	TableName string
	Alias     string
	Using     []TableReference
	Where     Expression
	Returning []Expression
	Pos       models.Location // Source position of the DELETE keyword (1-based line and column)
	// From is the source table list of the multi-table form
	// DELETE t1[, t2] FROM t1 JOIN t2 ... (MySQL, SQL Server). When set, the
	// targets (TableName/Alias and Tables) are written before FROM.
	From []TableReference
	// BeforeSystemTime is the point of MariaDB's DELETE HISTORY FROM t
	// BEFORE SYSTEM_TIME point; nil when the statement has none. DELETE
	// HISTORY itself is the HISTORY modifier.
	// The PARTITION list and the TIMESTAMP / TRANSACTION unit of the point
	// are in Extras.History.
	BeforeSystemTime Expression
	// TableNameQuote and AliasQuote record the delimiters of TableName and
	// Alias when they must be kept (see NameQuote).
	TableNameQuote NameQuote
	tableNameDots  NameDots
	AliasQuote     NameQuote
	// NoFrom reports DELETE t without FROM (Oracle, SQL Server), written
	// back that way.
	NoFrom bool
	// Extras holds modifiers, TOP, ONLY, extra targets, joins, OUTPUT,
	// ORDER BY, LIMIT and RETURNING INTO; nil when the statement has none
	// of them. See DMLTargetFields.
	Extras *DMLTargetFields
}

func (d *DeleteStatement) statementNode()      {}
func (d DeleteStatement) TokenLiteral() string { return "DELETE" }

func (d DeleteStatement) Children() []Node {
	children := make([]Node, 0)
	if d.With != nil {
		children = append(children, d.With)
	}
	for i := range d.Using {
		children = append(children, &d.Using[i])
	}
	for i := range d.From {
		children = append(children, &d.From[i])
	}
	if d.Extras != nil && d.Extras.History != nil {
		for _, partition := range d.Extras.History.Partitions {
			children = append(children, partition)
		}
	}
	if d.BeforeSystemTime != nil {
		children = append(children, d.BeforeSystemTime)
	}
	if d.Where != nil {
		children = append(children, d.Where)
	}
	children = append(children, nodifyExpressions(d.Returning)...)
	if d.Extras == nil {
		return children
	}
	return d.Extras.dmlTargetChildren(children)
}

// AlterTableStatement represents an ALTER TABLE statement.
//
// # Maintenance note
//
// AlterTableStatement is NOT produced by the parser. Parser.Parse* methods
// return [AlterStatement] (defined in alter.go) with Type == AlterTypeTable.
// AlterTableStatement is retained only so that existing code that constructs
// it directly (e.g. in tests or manual AST construction) continues to compile.
//
// Migration guide - prefer AlterStatement for all new code:
//
//	// Wrong (type assertion will never succeed at runtime):
//	stmt := tree.Statements[0].(*ast.AlterTableStatement)
//
//	// Correct:
//	stmt := tree.Statements[0].(*ast.AlterStatement)
//	tableName := stmt.Name // AlterStatement.Name holds the table name
type AlterTableStatement struct {
	Table   string
	Actions []AlterTableAction
}

func (a *AlterTableStatement) statementNode()      {}
func (a AlterTableStatement) TokenLiteral() string { return "ALTER TABLE" }
func (a AlterTableStatement) Children() []Node {
	children := make([]Node, len(a.Actions))
	for i := range a.Actions {
		children[i] = &a.Actions[i]
	}
	return children
}

// AlterTableAction represents an action in ALTER TABLE
type AlterTableAction struct {
	Type       string // ADD COLUMN, DROP COLUMN, MODIFY COLUMN, etc.
	ColumnName string
	ColumnDef  *ColumnDef
	Constraint *TableConstraint
}

func (a *AlterTableAction) expressionNode()     {}
func (a AlterTableAction) TokenLiteral() string { return a.Type }
func (a AlterTableAction) Children() []Node {
	children := make([]Node, 0)
	if a.ColumnDef != nil {
		children = append(children, a.ColumnDef)
	}
	if a.Constraint != nil {
		children = append(children, a.Constraint)
	}
	return children
}

// CreateIndexStatement represents a CREATE INDEX statement
type CreateIndexStatement struct {
	Unique      bool
	IfNotExists bool
	Name        string
	Table       string
	Columns     []IndexColumn
	Using       string
	Where       Expression

	// CreateIndexExtras holds the index kind, CONCURRENTLY, INCLUDE and
	// trailing options (see ddl_objects.go).
	CreateIndexExtras
	// NameQuote and TableQuote record the delimiters of Name and Table
	// when they must be kept (see NameQuote).
	NameQuote  NameQuote
	nameDots   NameDots
	TableQuote NameQuote
	tableDots  NameDots
}

func (c *CreateIndexStatement) statementNode()      {}
func (c CreateIndexStatement) TokenLiteral() string { return "CREATE INDEX" }
func (c CreateIndexStatement) Children() []Node {
	children := make([]Node, 0)
	if c.IndexType != nil {
		children = append(children, c.IndexType)
	}
	if c.IndexParameters != nil {
		children = append(children, c.IndexParameters)
	}
	if x := c.Fulltext; x != nil {
		if x.Key != nil {
			children = append(children, x.Key)
		}
		if x.Catalog != nil {
			children = append(children, x.Catalog)
		}
	}
	if c.Vector != nil && c.Vector.Accuracy != nil {
		children = append(children, c.Vector.Accuracy)
	}
	for i := range c.Columns {
		children = append(children, &c.Columns[i])
	}
	children = appendTableOptionChildren(children, c.Options)
	if c.Partitioning != nil {
		children = append(children, c.Partitioning)
	}
	for i := range c.PartitionDefs {
		children = append(children, &c.PartitionDefs[i])
	}
	if c.Where != nil {
		children = append(children, c.Where)
	}
	if c.SQLServer != nil {
		children = c.SQLServer.children(children)
	}
	return children
}

// MergeStatement represents a MERGE statement (SQL:2003 F312)
// Syntax: MERGE INTO target USING source ON condition
//
//	WHEN MATCHED THEN UPDATE/DELETE
//	WHEN NOT MATCHED THEN INSERT
//	WHEN NOT MATCHED BY SOURCE THEN UPDATE/DELETE
type MergeStatement struct {
	ReturningAliases []ReturningAlias
	Top              *TopClause
	// With is the WITH clause in front of the MERGE (PostgreSQL 15+, SQL
	// Server); nil when there is none.
	With        *WithClause
	TargetTable TableReference // The table being merged into
	TargetAlias string         // Optional alias for target
	SourceTable TableReference // The source table or subquery
	SourceAlias string         // Optional alias for source
	OnCondition Expression     // The join/match condition
	// Using is DuckDB's USING (a, b), written in place of ON; OnCondition is
	// then nil.
	Using       *MergeUsing
	WhenClauses []*MergeWhenClause // List of WHEN clauses
	Output      []Expression       // SQL Server OUTPUT clause columns
	OutputInto  *OutputInto        // SQL Server OUTPUT ... INTO target
	Returning   []Expression       // PostgreSQL 17 RETURNING list
	// TargetAliasQuote and SourceAliasQuote record the delimiters of
	// TargetAlias and SourceAlias when they must be kept (see NameQuote).
	TargetAliasQuote NameQuote
	SourceAliasQuote NameQuote
	// TargetAliasAS and SourceAliasAS record an AS the source wrote before
	// an alias that keeps it (see TableReference.AliasAS).
	TargetAliasAS, SourceAliasAS bool
	RemoveDuplicates             bool // Redshift simplified MERGE
}

func (m *MergeStatement) statementNode()      {}
func (m MergeStatement) TokenLiteral() string { return "MERGE" }

// Children returns the WITH clause, TargetTable, SourceTable, OnCondition, the
// WHEN clauses and the OUTPUT columns, in that order.
//
// The value receiver is kept for API compatibility. Called on a value it
// returns addresses into the receiver copy (one heap copy per call), while
// Walk and Inspect use childrenInPlace and visit the stored fields in place
// (#557).
func (m MergeStatement) Children() []Node { return m.childrenInPlace() }

// childrenInPlace is Children for a MergeStatement reached through a pointer:
// TargetTable and SourceTable are returned as pointers into *m itself.
func (m *MergeStatement) childrenInPlace() []Node {
	n := 3 + len(m.WhenClauses) + len(m.Output)
	if m.OnCondition != nil {
		n++
	}
	if m.With != nil {
		n++
	}
	children := make([]Node, 0, n)
	if m.With != nil {
		children = append(children, m.With)
	}
	if m.Top != nil {
		children = append(children, m.Top)
	}
	children = append(children, &m.TargetTable, &m.SourceTable)
	if m.OnCondition != nil {
		children = append(children, m.OnCondition)
	}
	if m.Using != nil {
		children = append(children, m.Using)
	}
	for _, when := range m.WhenClauses {
		children = append(children, when)
	}
	for _, e := range m.Output {
		children = append(children, e)
	}
	if m.OutputInto != nil {
		children = append(children, m.OutputInto)
	}
	return append(children, nodifyExpressions(m.Returning)...)
}

// MergeWhenClause represents a WHEN clause in a MERGE statement
// Types: MATCHED, NOT_MATCHED, NOT_MATCHED_BY_SOURCE
type MergeWhenClause struct {
	Type      string       // "MATCHED", "NOT_MATCHED", "NOT_MATCHED_BY_SOURCE"
	Condition Expression   // Optional AND condition
	Action    *MergeAction // The action to perform (UPDATE/INSERT/DELETE)
}

func (w *MergeWhenClause) expressionNode()     {}
func (w MergeWhenClause) TokenLiteral() string { return "WHEN " + w.Type }
func (w MergeWhenClause) Children() []Node {
	children := make([]Node, 0)
	if w.Condition != nil {
		children = append(children, w.Condition)
	}
	if w.Action != nil {
		children = append(children, w.Action)
	}
	return children
}

// MergeAction represents the action in a WHEN clause
// ActionType: UPDATE, INSERT, DELETE
type MergeAction struct {
	ActionType    string       // "UPDATE", "INSERT", "DELETE"
	SetClauses    []SetClause  // For UPDATE: SET column = value pairs
	Columns       []string     // For INSERT: column list
	Values        []Expression // For INSERT: value list
	DefaultValues bool         // For INSERT: use DEFAULT VALUES
	// InsertRow is the BigQuery INSERT ROW, which inserts every column of
	// the source row (no Columns or Values).
	InsertRow  bool
	AllColumns bool           // Snowflake UPDATE or INSERT ALL
	Overriding OverridingMode // PostgreSQL INSERT OVERRIDING ... VALUE
	By         string         // NAME for ALL BY NAME
	// Where is the Oracle action predicate: UPDATE SET ... WHERE cond or
	// INSERT ... VALUES (...) WHERE cond.
	Where Expression
	// DeleteWhere is the Oracle UPDATE SET ... DELETE WHERE cond predicate.
	DeleteWhere Expression
	// ColumnQuotes records the delimiters of each Columns entry by index
	// (nil when no column keeps delimiters); see NameQuote.
	ColumnQuotes []NameQuote
	// InsertColumnRefs holds Oracle qualified INSERT column names by index
	// into Columns. A missing or nil entry denotes an unqualified name.
	InsertColumnRefs []*Identifier
	// DuckDB holds the parts of an action that only DuckDB has.
	DuckDB *DuckDBMergeAction
}

func (a *MergeAction) expressionNode()     {}
func (a MergeAction) TokenLiteral() string { return a.ActionType }
func (a MergeAction) Children() []Node {
	children := make([]Node, 0)
	for i := range a.SetClauses {
		children = append(children, &a.SetClauses[i])
	}
	for _, val := range a.Values {
		children = append(children, val)
	}
	if a.Where != nil {
		children = append(children, a.Where)
	}
	if a.DeleteWhere != nil {
		children = append(children, a.DeleteWhere)
	}
	for _, ref := range a.InsertColumnRefs {
		if ref != nil {
			children = append(children, ref)
		}
	}
	if a.DuckDB != nil && a.DuckDB.ErrorMessage != nil {
		children = append(children, a.DuckDB.ErrorMessage)
	}
	return children
}

// SetClause represents a SET clause in UPDATE (also used in MERGE UPDATE)
type SetClause struct {
	Column string
	Value  Expression
	// ColumnQuote records the delimiters of Column's parts when they must
	// be kept (see NameQuote).
	ColumnQuote NameQuote
	columnDots  NameDots
	// Tuple is the column list of a tuple target, (a, b) = (x, y), whose
	// Column is empty; nil for a single-column target. It sits behind a
	// pointer so the common single-column SetClause keeps its 48-byte size.
	Tuple *SetTuple
}

// SetTuple is the parenthesized column list of a tuple SET target (MERGE
// UPDATE SET (a, b) = (x, y)). Quotes records the delimiters of each Columns
// entry by index (nil when none keeps delimiters).
type SetTuple struct {
	Columns []string
	Quotes  []NameQuote
	dots    []NameDots
}

func (s *SetClause) expressionNode()     {}
func (s SetClause) TokenLiteral() string { return s.Column }

// TargetSQL returns the assignment target as SQL: the column name, or the
// parenthesized column list of a tuple target. nq maps each recorded
// delimiter set to the one to write; nil keeps them as recorded.
func (s *SetClause) TargetSQL(nq func(NameQuote) NameQuote) string {
	conv := func(q NameQuote) NameQuote {
		if nq == nil {
			return q
		}
		return nq(q)
	}
	if s.Tuple == nil || len(s.Tuple.Columns) == 0 {
		return QuoteQualifiedNameDots(s.Column, conv(s.ColumnQuote), s.columnDots)
	}
	var sb strings.Builder
	sb.WriteByte('(')
	for i, c := range s.Tuple.Columns {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(QuoteQualifiedNameDots(c, conv(nameQuoteAt(s.Tuple.Quotes, i)), dotsAt(s.Tuple.dots, i)))
	}
	sb.WriteByte(')')
	return sb.String()
}
func (s SetClause) Children() []Node {
	if s.Value != nil {
		return []Node{s.Value}
	}
	return nil
}

// CreateViewStatement represents a CREATE VIEW statement
// Syntax: CREATE [OR REPLACE] [TEMP|TEMPORARY] VIEW [IF NOT EXISTS] name [(columns)] AS select
type CreateViewStatement struct {
	ColumnOptions  [][]TableOption            // BigQuery OPTIONS by column index
	Tags           *ColumnConstraint          // Snowflake [WITH] TAG
	ColumnPolicies map[int][]ColumnConstraint // Snowflake masking and tag clauses by column
	RowAccess      *PolicyBinding
	ColumnComments map[int]string // Snowflake comments by column index
	OrReplace      bool
	Temporary      bool
	IfNotExists    bool
	Name           string
	Columns        []string  // Optional column list
	Query          Statement // The SELECT statement
	WithOption     string    // PostgreSQL: WITH (CHECK OPTION | CASCADED | LOCAL)

	// ViewExtras holds OR ALTER, SECURE / FORCE modifiers and WITH READ
	// ONLY (see ddl_objects.go).
	ViewExtras
	// NameQuote records the delimiters of Name when they must be kept, and
	// ColumnQuotes those of each Columns entry by index (nil when no column
	// keeps delimiters); see NameQuote.
	NameQuote    NameQuote
	nameDots     NameDots
	ColumnQuotes []NameQuote
}

func (c *CreateViewStatement) statementNode()      {}
func (c CreateViewStatement) TokenLiteral() string { return "CREATE VIEW" }
func (c CreateViewStatement) Children() []Node {
	var children []Node
	for _, o := range c.ColumnOptions {
		children = appendTableOptionChildren(children, o)
	}
	children = appendTableOptionChildren(children, c.Options)
	if c.RowAccess != nil {
		children = append(children, c.RowAccess)
	}
	if c.Tags != nil {
		children = append(children, c.Tags)
	}
	if len(c.ColumnPolicies) > 0 {
		for i := range c.Columns {
			policies := c.ColumnPolicies[i]
			for j := range policies {
				children = append(children, &policies[j])
			}
		}
	}
	if c.Query != nil {
		children = append(children, c.Query)
	}
	return appendSettingValues(children, c.QuerySettings)
}

// CreateMaterializedViewStatement represents a CREATE MATERIALIZED VIEW statement
// Syntax: CREATE MATERIALIZED VIEW [IF NOT EXISTS] name [(columns)] AS select [WITH [NO] DATA]
type CreateMaterializedViewStatement struct {
	PartitionExpr Expression       // BigQuery PARTITION BY
	ClusterBy     []Expression     // BigQuery CLUSTER BY
	RefreshEvery  *RefreshInterval // ClickHouse REFRESH EVERY
	IfNotExists   bool
	Name          string
	Columns       []string  // Optional column list
	Query         Statement // The SELECT statement
	WithData      *bool     // nil = default, true = WITH DATA, false = WITH NO DATA
	Tablespace    string    // Optional tablespace (PostgreSQL)
	AccessMethod  *Ident    // PostgreSQL USING table_access_method

	// ViewExtras holds OR REPLACE, the ClickHouse TO target, column
	// definitions, ENGINE clauses and POPULATE, and the Oracle BUILD /
	// REFRESH clauses (see ddl_objects.go).
	ViewExtras
	CopyGrantsBeforeColumns bool // Snowflake COPY GRANTS before the column list
	// OrReplace is CREATE OR REPLACE MATERIALIZED VIEW.
	OrReplace bool
	// NameQuote records the delimiters of Name, and ColumnQuotes those of
	// each Columns entry by index (nil when none keeps delimiters); see
	// NameQuote.
	NameQuote    NameQuote
	nameDots     NameDots
	ColumnQuotes []NameQuote
}

func (c *CreateMaterializedViewStatement) statementNode()      {}
func (c CreateMaterializedViewStatement) TokenLiteral() string { return "CREATE MATERIALIZED VIEW" }
func (c CreateMaterializedViewStatement) Children() []Node {
	var children []Node
	if c.RefreshEvery != nil {
		children = appendExprChild(children, c.RefreshEvery.Count)
	}
	children = appendExprChild(children, c.PartitionExpr)
	children = appendExprChildren(children, c.ClusterBy)
	for i := range c.ColumnDefs {
		children = append(children, &c.ColumnDefs[i])
	}
	if c.AccessMethod != nil {
		children = append(children, c.AccessMethod)
	}
	children = appendTableOptionChildren(children, c.EngineOptions)
	children = appendTableOptionChildren(children, c.Options)
	children = appendEngineChildren(children, c.Engine)
	children = appendExprChild(children, c.RefreshStart)
	children = appendExprChild(children, c.RefreshNext)
	if c.Query != nil {
		children = append(children, c.Query)
	}
	return appendSettingValues(children, c.QuerySettings)
}

// RefreshMaterializedViewStatement represents a REFRESH MATERIALIZED VIEW statement
// Syntax: REFRESH MATERIALIZED VIEW [CONCURRENTLY] name [WITH [NO] DATA]
type RefreshMaterializedViewStatement struct {
	Concurrently   bool
	DependencyMode RefreshDependencyMode // Redshift CASCADE or RESTRICT
	NameQuote      NameQuote             // Delimited parts of Name to keep
	nameDots       NameDots
	Name           string
	WithData       *bool // nil = default, true = WITH DATA, false = WITH NO DATA
}

func (r *RefreshMaterializedViewStatement) statementNode()      {}
func (r RefreshMaterializedViewStatement) TokenLiteral() string { return "REFRESH MATERIALIZED VIEW" }
func (r RefreshMaterializedViewStatement) Children() []Node     { return nil }

// DropStatement represents a DROP statement for tables, views, indexes, etc.
// Syntax: DROP object_type [IF EXISTS] name [CASCADE|RESTRICT]
type DropStatement struct {
	Pos         models.Location // Source position of the DROP keyword (1-based line and column)
	ObjectType  string          // TABLE, VIEW, MATERIALIZED VIEW, INDEX, etc.
	IfExists    bool
	Names       []string // Can drop multiple objects
	CascadeType string   // CASCADE, RESTRICT, or empty

	// DropExtras holds DROP INDEX ... ON table, CONCURRENTLY, TEMPORARY,
	// PURGE and ClickHouse ON CLUSTER / SYNC (see ddl_objects.go).
	DropExtras
	// NameQuotes records the delimiters of each Names entry by index (nil
	// when none keeps delimiters); see NameQuote.
	NameQuotes []NameQuote
	nameDots   []NameDots
	// IndexOptions holds the MySQL DROP INDEX options in the order written.
	IndexOptions []TableOption
	// Settings holds ClickHouse trailing SETTINGS.
	Settings           []QuerySetting
	ParameterizedNames []*ClickHouseParameterizedName // sparse, indexed by Names
}

func (d *DropStatement) statementNode()      {}
func (d DropStatement) TokenLiteral() string { return "DROP " + d.ObjectType }
func (d DropStatement) Children() []Node {
	children := appendTableOptionChildren(nil, d.IndexOptions)
	children = appendSettingValues(children, d.Settings)
	for _, name := range d.ParameterizedNames {
		if name != nil {
			children = append(children, name)
		}
	}
	if d.SQLServerIndexes == nil {
		return children
	}
	for i := range d.SQLServerIndexes.Targets {
		x := &d.SQLServerIndexes.Targets[i]
		if x.Table.Name != "" {
			children = append(children, &x.Table)
		}
		for _, opt := range x.Options {
			if opt.Placement != nil && opt.Placement.PartitionColumn != nil {
				children = append(children, opt.Placement.PartitionColumn)
			}
		}
	}
	return children
}

// TruncateStatement represents a TRUNCATE TABLE statement
// Syntax: TRUNCATE [TABLE] table_name [, table_name ...] [RESTART IDENTITY | CONTINUE IDENTITY] [CASCADE | RESTRICT]
type TruncateStatement struct {
	Partitions       []PartitionRange
	Pos              models.Location // Source position of the TRUNCATE keyword (1-based line and column)
	Tables           []string        // Table names to truncate
	RestartIdentity  bool            // RESTART IDENTITY - reset sequences
	ContinueIdentity bool            // CONTINUE IDENTITY - keep sequences (default)
	CascadeType      string          // CASCADE, RESTRICT, or empty
	// Storage is Oracle DROP STORAGE / REUSE STORAGE (or DROP ALL STORAGE),
	// or empty.
	Storage string
	// TableQuotes records the delimiters of each Tables entry by index (nil
	// when none keeps delimiters); see NameQuote.
	TableQuotes []NameQuote
	tableDots   []NameDots
	// IfExists is the IF EXISTS of TRUNCATE TABLE IF EXISTS (ClickHouse).
	IfExists bool
	// MaterializedView records Snowflake TRUNCATE MATERIALIZED VIEW.
	MaterializedView bool
	// Only marks, by index into Tables, the names written with the
	// PostgreSQL ONLY modifier (TRUNCATE ONLY t); nil when none is.
	Only []bool
}

func (t *TruncateStatement) statementNode() {}
func (t TruncateStatement) TokenLiteral() string {
	if t.MaterializedView {
		return "TRUNCATE MATERIALIZED VIEW"
	}
	return "TRUNCATE TABLE"
}
func (t TruncateStatement) Children() []Node {
	var out []Node
	for _, r := range t.Partitions {
		if r.Start != nil {
			out = append(out, r.Start)
		}
		if r.End != nil {
			out = append(out, r.End)
		}
	}
	return out
}

// PragmaStatement represents a SQLite PRAGMA statement.
// Examples: PRAGMA table_info(users), PRAGMA journal_mode = WAL, PRAGMA integrity_check
type PragmaStatement struct {
	Name  string // Pragma name, e.g. "table_info"
	Arg   string // Optional: parenthesized arg, e.g. "users"
	Value string // Optional: assigned value, e.g. "WAL"

	Schema string // Optional: schema qualifier, e.g. "main" in PRAGMA main.synchronous

	// ArgQuoted and ValueQuoted record that Arg or Value was written as a
	// single-quoted string (PRAGMA table_info('t')), so SQL() writes the quotes
	// back instead of printing a bare name.
	ArgQuoted   bool
	ValueQuoted bool
}

func (p *PragmaStatement) statementNode()      {}
func (p PragmaStatement) TokenLiteral() string { return "PRAGMA" }
func (p PragmaStatement) Children() []Node     { return nil }

// ShowStatement represents MySQL SHOW commands (SHOW TABLES, SHOW DATABASES, SHOW CREATE TABLE x, etc.)
type ShowStatement struct {
	ShowType               string // TABLES, DATABASES, CREATE TABLE, COLUMNS, INDEX, etc.
	ObjectName             string // For SHOW CREATE TABLE x, SHOW COLUMNS FROM x, etc.
	From                   string // For SHOW ... FROM database
	ObjectQuote, FromQuote NameQuote
	ObjectDots             NameDots
}

func (s *ShowStatement) statementNode()      {}
func (s ShowStatement) TokenLiteral() string { return "SHOW" }
func (s ShowStatement) Children() []Node     { return nil }

// DescribeStatement represents MySQL DESCRIBE/DESC/EXPLAIN table commands
type DescribeStatement struct {
	// Source is what DESCRIBE reads when that is not a named object: a
	// ClickHouse subquery or table function, or the query id of Snowflake
	// DESC RESULT (ObjectKind is RESULT).
	Settings     []QuerySetting // ClickHouse trailing SETTINGS
	OutputFormat *ClickHouseStatementFormat
	Source       Expression
	TableName    string
	TableQuote   NameQuote
	TableDots    NameDots

	Keyword    string                 // DESCRIBE, DESC or EXPLAIN as written; "" renders DESCRIBE
	ObjectKind string                 // object kind written before the name (TABLE, VIEW, STAGE, ...), upper-cased
	Filter     string                 // MySQL DESCRIBE tbl [col_name | 'wild']: the column or pattern as written
	Details    *DescribeObjectDetails // Snowflake routine signature or table description type
}

func (d *DescribeStatement) statementNode()      {}
func (d DescribeStatement) TokenLiteral() string { return "DESCRIBE" }
func (d DescribeStatement) Children() []Node {
	nodes := appendSettingValues(appendExprChild(nil, d.Source), d.Settings)
	if d.Details != nil {
		nodes = append(nodes, &d.Details.Name)
	}
	return nodes
}

// ExplainStatement represents EXPLAIN / DESCRIBE / DESC applied to a
// statement, e.g. "EXPLAIN ANALYZE SELECT ...", "EXPLAIN (FORMAT JSON) ...",
// "EXPLAIN QUERY PLAN ..." (SQLite) or "DESCRIBE PIPELINE ..." (ClickHouse).
// DESCRIBE of a table name is a DescribeStatement instead.
type ExplainStatement struct {
	Keyword          string     // EXPLAIN, DESCRIBE or DESC, upper-cased
	Options          string     // text between the keyword and the statement, e.g. "ANALYZE VERBOSE"
	Statement        Statement  // the explained statement
	ConnectionID     Expression // MySQL and MariaDB EXPLAIN ... FOR CONNECTION
	ConnectionFormat string
	Mode             ExplainMode    // optional ClickHouse plan kind
	Settings         []QuerySetting // ClickHouse options written before the query
	InSubquery       bool           // ClickHouse EXPLAIN as a subquery
	Parens           uint8          // parentheses inside the table subquery's own pair
	// StructuredOptions holds the options of a PostgreSQL EXPLAIN of a
	// prepared statement, CREATE TABLE AS, or CREATE MATERIALIZED VIEW.
	StructuredOptions *ExplainOptions
}

func (e *ExplainStatement) statementNode()      {}
func (e ExplainStatement) TokenLiteral() string { return e.Keyword }
func (e ExplainStatement) Children() []Node     { return e.appendChildren(nil) }

func (e *ExplainStatement) appendChildren(children []Node) []Node {
	children = appendExprChild(children, e.ConnectionID)
	children = appendSettingValues(children, e.Settings)
	if e.StructuredOptions != nil {
		for i := range e.StructuredOptions.Items {
			children = append(children, &e.StructuredOptions.Items[i])
		}
	}
	if e.Statement != nil {
		children = append(children, e.Statement)
	}
	return children
}

// UnsupportedStatement represents a SQL statement that was parsed but not
// fully modeled in the AST. The parser consumed and validated the tokens
// but no dedicated AST node exists yet for this statement kind.
//
// Consumers should use Kind to identify the operation (e.g., "USE", "COPY",
// "CREATE STAGE") and RawSQL for the original text. Tools that do
// switch stmt.(type) should handle this case explicitly rather than
// falling through to a default that assumes the statement is well-structured.
type UnsupportedStatement struct {
	Kind   string // Operation kind: "USE", "COPY", "PUT", "GET", "LIST", "REMOVE", "CREATE STAGE", etc.
	RawSQL string // Original SQL fragment for round-trip fidelity
}

func (u *UnsupportedStatement) statementNode()      {}
func (u UnsupportedStatement) TokenLiteral() string { return u.Kind }
func (u UnsupportedStatement) Children() []Node     { return nil }

// ReplaceStatement represents MySQL REPLACE INTO statement
type ReplaceStatement struct {
	TableName string
	Columns   []Expression
	Values    [][]Expression
	// Query is the source of REPLACE ... SELECT.
	Query QueryExpression
	// SetSyntax marks REPLACE t SET col = expr, ... (Columns plus one Values row).
	SetSyntax bool
	// NoInto reports REPLACE t without INTO and EmptyColumnList an empty
	// column list, REPLACE t () VALUES (); both are written back that way.
	NoInto, EmptyColumnList bool
	// TableNameQuote records the delimiters of TableName when they must be
	// kept (see NameQuote).
	TableNameQuote NameQuote
	tableNameDots  NameDots
	// Returning is the MariaDB RETURNING list.
	Returning []Expression `astjson:"after=SetSyntax"`
}

func (r *ReplaceStatement) statementNode()      {}
func (r ReplaceStatement) TokenLiteral() string { return "REPLACE" }
func (r ReplaceStatement) Children() []Node {
	children := make([]Node, 0)
	children = append(children, nodifyExpressions(r.Columns)...)
	for _, row := range r.Values {
		children = append(children, nodifyExpressions(row)...)
	}
	if r.Query != nil {
		children = append(children, r.Query)
	}
	return append(children, nodifyExpressions(r.Returning)...)
}

// ── MariaDB SEQUENCE DDL (10.3+) ───────────────────────────────────────────

// CycleOption represents the CYCLE behavior for a sequence.
type CycleOption int

const (
	// CycleUnspecified means no CYCLE or NOCYCLE clause was given (database default applies).
	CycleUnspecified CycleOption = iota
	// CycleBehavior means CYCLE — sequence wraps around when it reaches min/max.
	CycleBehavior
	// NoCycleBehavior means NOCYCLE / NO CYCLE — sequence errors on overflow.
	NoCycleBehavior
)

// SequenceOptions holds configuration for CREATE SEQUENCE and ALTER SEQUENCE.
// Fields are pointers so that unspecified options are distinguishable from zero values.
type SequenceOptions struct {
	// DataType is the MariaDB AS int_type of the sequence, upper-cased with
	// its sign, e.g. "BIGINT" or "TINYINT UNSIGNED"; empty when not given.
	DataType    string
	StartWith   *LiteralValue // START WITH n
	IncrementBy *LiteralValue // INCREMENT BY n (default 1)
	MinValue    *LiteralValue // MINVALUE n or nil when NO MINVALUE
	MaxValue    *LiteralValue // MAXVALUE n or nil when NO MAXVALUE
	// NoMinValue and NoMaxValue are an explicit NO MINVALUE / NOMINVALUE and
	// NO MAXVALUE / NOMAXVALUE; they matter in ALTER SEQUENCE, where they
	// reset the bound to its default.
	NoMinValue bool
	NoMaxValue bool
	Cache      *LiteralValue // CACHE n or nil when NO CACHE / NOCACHE
	CycleMode  CycleOption   // CYCLE / NOCYCLE / NO CYCLE (CycleUnspecified if not specified)
	NoCache    bool          // NOCACHE (explicit; Cache=nil alone is ambiguous)
	Restart    bool          // bare RESTART (reset to start value)
	// Forms records how each valued option was spelled, two bits per
	// option (SeqStart .. SeqRestart): SeqFormWord for START WITH,
	// INCREMENT BY, RESTART WITH and the bare MINVALUE n / MAXVALUE n /
	// CACHE n; SeqFormEquals for START = n (MariaDB, Snowflake); SeqFormBare
	// for START n, INCREMENT n and RESTART n. Renderers write it back. It
	// shares the flags' word.
	Forms       uint16        `astjson:"after=RestartWith"`
	RestartWith *LiteralValue // RESTART WITH n (explicit restart value)
}

// Sequence option slots of SequenceOptions.Forms.
const (
	SeqStart = iota
	SeqIncrement
	SeqMinValue
	SeqMaxValue
	SeqCache
	SeqRestart
)

// Spellings of a sequence option value (SequenceOptions.Forms).
const (
	SeqFormWord uint16 = iota
	SeqFormEquals
	SeqFormBare
)

// SetForm records the spelling of option slot.
func (o *SequenceOptions) SetForm(slot int, form uint16) {
	o.Forms = o.Forms&^(3<<(2*slot)) | (form&3)<<(2*slot)
}

// Form returns the spelling recorded for option slot.
func (o *SequenceOptions) Form(slot int) uint16 {
	return o.Forms >> (2 * slot) & 3
}

// CreateSequenceStatement represents:
//
//	CREATE [OR REPLACE] [TEMPORARY] SEQUENCE [IF NOT EXISTS] name [options...] [table options]
type CreateSequenceStatement struct {
	Name        *Identifier
	OrReplace   bool
	IfNotExists bool
	// Temporary is MariaDB CREATE TEMPORARY SEQUENCE.
	Temporary bool
	Options   SequenceOptions
	// TableOptions are the MariaDB table options of the sequence's backing
	// table (ENGINE = InnoDB, COMMENT = '...').
	TableOptions []TableOption
	Pos          models.Location // Source position of the CREATE keyword (1-based line and column)
}

func (s *CreateSequenceStatement) statementNode()       {}
func (s *CreateSequenceStatement) TokenLiteral() string { return "CREATE" }
func (s *CreateSequenceStatement) Children() []Node {
	if s.Name != nil {
		return []Node{s.Name}
	}
	return nil
}

// DropSequenceStatement represents:
//
//	DROP SEQUENCE [IF EXISTS | IF NOT EXISTS] name [, name ...]
type DropSequenceStatement struct {
	Name     *Identifier
	IfExists bool
	// MoreNames are the names after the first of MariaDB DROP SEQUENCE a, b.
	MoreNames []*Identifier
	Pos       models.Location // Source position of the DROP keyword (1-based line and column)
}

func (s *DropSequenceStatement) statementNode()       {}
func (s *DropSequenceStatement) TokenLiteral() string { return "DROP" }
func (s *DropSequenceStatement) Children() []Node {
	var children []Node
	if s.Name != nil {
		children = append(children, s.Name)
	}
	for _, n := range s.MoreNames {
		if n != nil {
			children = append(children, n)
		}
	}
	return children
}

// AlterSequenceStatement represents:
//
//	ALTER SEQUENCE [IF EXISTS] name [options...]
type AlterSequenceStatement struct {
	Name     *Identifier
	IfExists bool
	Options  SequenceOptions
	Pos      models.Location // Source position of the ALTER keyword (1-based line and column)
}

func (s *AlterSequenceStatement) statementNode()       {}
func (s *AlterSequenceStatement) TokenLiteral() string { return "ALTER" }
func (s *AlterSequenceStatement) Children() []Node {
	if s.Name != nil {
		return []Node{s.Name}
	}
	return nil
}
