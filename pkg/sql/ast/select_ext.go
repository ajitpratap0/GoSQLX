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

// select_ext.go holds the SELECT-body clause nodes added for dialect
// coverage: LIMIT/OFFSET expressions, ClickHouse LIMIT BY and FORMAT, GROUP BY
// modifiers, SELECT ... INTO, SQL Server FOR JSON/XML and OPTION (...) query
// hints, MySQL select modifiers, and their SQL rendering.

package ast

import (
	"bytes"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// GroupByModifiers are the GROUP BY modifiers that are not grouping
// expressions themselves.
//
//   - All: GROUP BY ALL (Snowflake, ClickHouse, DuckDB, Databricks); GroupBy
//     is then empty.
//   - WithRollup / WithCube: MySQL, MariaDB, SQL Server and ClickHouse
//     trailing GROUP BY a, b WITH ROLLUP / WITH CUBE. These are kept as
//     written because MariaDB has no ROLLUP(a, b) form (the transpiler
//     converts between the two forms where the target needs it).
//   - WithTotals: ClickHouse GROUP BY ... WITH TOTALS.
type GroupByModifiers struct {
	All        bool
	WithRollup bool
	WithCube   bool
	WithTotals bool
	// Distinct is the SQL:2016 / PostgreSQL 14 set quantifier GROUP BY
	// DISTINCT, which removes duplicate grouping sets.
	Distinct bool
}

// SelectExtras holds the less common, dialect-specific clauses of a SELECT.
// It is a pointer on SelectStatement (SelectStatement.Extras) so the many
// statements without any of them pay one word instead of about a hundred
// bytes, which keeps SelectStatement in a smaller allocation size class.
// Code that sets one of these clauses must allocate Extras first; code that
// reads them must allow Extras to be nil.
type SelectExtras struct {
	GroupByModifiers GroupByModifiers // GROUP BY ALL, WITH ROLLUP / CUBE / TOTALS
	OrderSiblings    bool             // Oracle ORDER SIBLINGS BY
	// Parens counts the parentheses written around the SELECT before its
	// ORDER BY / LIMIT / OFFSET / FETCH, as in "(SELECT a FROM t) ORDER BY
	// a"; OuterParens counts those written around the whole SELECT, as in
	// "((SELECT a FROM t) ORDER BY a)". Only a query written in parentheses
	// on its own (a statement, or "((SELECT ...))" in a derived table)
	// records them; parentheses around a set operation operand are kept in
	// SetOperation.LeftParenthesized / RightParenthesized. Renderers write
	// them back for the source dialect; ClearSourceSpellings resets them.
	// The parser's recursion limit (MaxRecursionDepth) keeps them far below
	// 255, so they are bytes in the padding after OrderSiblings and
	// SelectExtras keeps its size class with Model. JSON writes them after
	// MySQL.
	Parens      uint8 `astjson:"after=MySQL"`
	OuterParens uint8 `astjson:"after=Parens"`

	LimitExpr     Expression // LIMIT value that is not a plain integer ($1, ?, -1, 1 + 1); Limit wins when both are set
	OffsetExpr    Expression // OFFSET value that is not a plain integer; Offset wins when both are set
	LimitAll      bool       // PostgreSQL LIMIT ALL
	OffsetRows    bool       // OFFSET n ROW / ROWS
	LimitWithTies bool       // ClickHouse LIMIT n WITH TIES
	LimitComma    bool       // MySQL / MariaDB / SQLite / ClickHouse LIMIT offset, count
	OffsetFirst   bool       // OFFSET m LIMIT n: OFFSET written before LIMIT (PostgreSQL)
	// WithBeforeParens reports that the WITH clause was written before the
	// parentheses Parens counts ("WITH c AS (...) (SELECT ...)").
	WithBeforeParens bool `astjson:"after=OuterParens"`
	// DistinctWord preserves a SELECT quantifier spelling: DISTINCTROW
	// (MySQL, MariaDB), UNIQUE (Oracle), or PostgreSQL's explicit ALL on an
	// empty target list. DistinctPlain is the zero value.
	DistinctWord DistinctSynonym `astjson:"after=SelectModifiers"`
	// SelectAs is the BigQuery SELECT AS STRUCT / SELECT AS VALUE result
	// shape; JSON writes it after Model.
	SelectAs SelectShape `astjson:"after=Model"`

	SelectModifiers []string           // MySQL/MariaDB HIGH_PRIORITY, STRAIGHT_JOIN, SQL_CALC_FOUND_ROWS, ... after SELECT [DISTINCT]
	Into            *SelectInto        // SELECT ... INTO table / variables / OUTFILE
	Interpolate     *InterpolateClause // ClickHouse ORDER BY ... WITH FILL INTERPOLATE (col AS expr, ...)
	LimitBy         *LimitByClause     // ClickHouse LIMIT n [OFFSET m] BY expr, ...
	ForOutput       *ForOutputClause   // SQL Server FOR JSON / FOR XML / FOR BROWSE
	QueryHints      []QueryHint        // SQL Server OPTION (hint, ...)
	OutputFormat    string             // ClickHouse FORMAT name
	// MySQL holds the clauses that only MySQL and MariaDB have after LIMIT,
	// nil when absent.
	MySQL *MySQLSelect
	// Model is the Oracle MODEL clause, nil when absent.
	Model *ModelClause
	// DuckDB holds the DuckDB-only parts of the SELECT, nil when absent.
	DuckDB *DuckDBSelect
	// ClickHouse holds the ClickHouse-only parts of the SELECT that have no
	// field of their own, nil when absent.
	ClickHouse *ClickHouseSelect
}

// ClickHouseSelect holds the rare ClickHouse parts of a SELECT
// (SelectExtras.ClickHouse).
type ClickHouseSelect struct {
	LocalSettings bool                 // SETTINGS on a nested or INSERT source query
	ArrayJoins    []ArrayJoinPlacement // ARRAY JOINs interleaved with regular joins
}

// EnsureClickHouse returns x.ClickHouse, allocating it on first use.
func (x *SelectExtras) EnsureClickHouse() *ClickHouseSelect {
	if x.ClickHouse == nil {
		x.ClickHouse = new(ClickHouseSelect)
	}
	return x.ClickHouse
}

// InterleavedArrayJoins returns the ClickHouse ARRAY JOINs written between
// regular joins, nil when there are none.
func (x *SelectExtras) InterleavedArrayJoins() []ArrayJoinPlacement {
	if x == nil || x.ClickHouse == nil {
		return nil
	}
	return x.ClickHouse.ArrayJoins
}

// MySQLSelect holds the clauses that follow LIMIT in MySQL and MariaDB only
// (SelectExtras.MySQL).
type MySQLSelect struct {
	RowsExamined Expression    // MariaDB LIMIT ... ROWS EXAMINED n
	Procedure    *FunctionCall // MySQL / MariaDB PROCEDURE ANALYSE(...)
}

// SelectShape is the BigQuery SELECT AS STRUCT / SELECT AS VALUE result
// shape of a SELECT (SelectExtras.SelectAs).
type SelectShape uint8

const (
	// SelectAsNone is a plain SELECT.
	SelectAsNone SelectShape = iota
	// SelectAsStruct is SELECT AS STRUCT.
	SelectAsStruct
	// SelectAsValue is SELECT AS VALUE.
	SelectAsValue
)

// SelectShapeOf returns the SelectShape of the word after SELECT AS
// (STRUCT or VALUE, case-insensitive); SelectAsNone for any other word.
func SelectShapeOf(word string) SelectShape {
	switch {
	case strings.EqualFold(word, "STRUCT"):
		return SelectAsStruct
	case strings.EqualFold(word, "VALUE"):
		return SelectAsValue
	}
	return SelectAsNone
}

// SelectAsText returns "AS STRUCT" or "AS VALUE" for v, "" for
// SelectAsNone.
func SelectAsText(v SelectShape) string {
	switch v {
	case SelectAsStruct:
		return "AS STRUCT"
	case SelectAsValue:
		return "AS VALUE"
	}
	return ""
}

// MarshalText encodes v as STRUCT, VALUE or "" for SelectAsNone.
func (v SelectShape) MarshalText() ([]byte, error) {
	switch v {
	case SelectAsStruct:
		return []byte("STRUCT"), nil
	case SelectAsValue:
		return []byte("VALUE"), nil
	}
	return []byte{}, nil
}

// UnmarshalText decodes the text MarshalText writes.
func (v *SelectShape) UnmarshalText(text []byte) error {
	*v = SelectShapeOf(string(text))
	return nil
}

// ModelClause is the Oracle MODEL clause of a query, written after GROUP BY /
// HAVING and the hierarchical clauses:
//
//	MODEL [IGNORE NAV | KEEP NAV] [UNIQUE DIMENSION | UNIQUE SINGLE REFERENCE]
//	  [RETURN {UPDATED | ALL} ROWS] [REFERENCE name ON (query) ...]
//	  [MAIN name] [PARTITION BY (...)] DIMENSION BY (...) MEASURES (...)
//	  [RULES [UPDATE | UPSERT [ALL]] [AUTOMATIC | SEQUENTIAL ORDER]
//	  [ITERATE (n) [UNTIL (cond)]]] (rule, ...)
//
// Its spreadsheet rules (cell references s[2001], FOR loops, CV()) exist in
// Oracle only, so the clause is kept as written: Text is everything after the
// MODEL keyword, re-rendered from the tokens. Transpiling to another dialect
// refuses it.
type ModelClause struct {
	Text string
	Pos  models.Location
}

// SQL returns "MODEL " followed by the clause text.
func (m *ModelClause) SQL() string {
	if m == nil || m.Text == "" {
		return ""
	}
	return "MODEL " + m.Text
}

// DistinctSynonym is the keyword a SELECT used for DISTINCT
// (SelectExtras.DistinctWord).
type DistinctSynonym uint8

const (
	// DistinctPlain is DISTINCT itself.
	DistinctPlain DistinctSynonym = iota
	// DistinctRow is the MySQL / MariaDB synonym DISTINCTROW.
	DistinctRow
	// DistinctUnique is the Oracle synonym UNIQUE.
	DistinctUnique
	// SelectAllRows preserves explicit ALL when a PostgreSQL SELECT has no targets.
	SelectAllRows
)

// DistinctSynonymOf returns the DistinctSynonym spelled word
// (case-insensitive); DistinctPlain for any other word.
func DistinctSynonymOf(word string) DistinctSynonym {
	switch {
	case strings.EqualFold(word, "DISTINCTROW"):
		return DistinctRow
	case strings.EqualFold(word, "UNIQUE"):
		return DistinctUnique
	}
	return DistinctPlain
}

// Keyword returns the keyword d stands for, upper-case.
func (d DistinctSynonym) Keyword() string {
	switch d {
	case DistinctRow:
		return "DISTINCTROW"
	case DistinctUnique:
		return "UNIQUE"
	case SelectAllRows:
		return "ALL"
	}
	return "DISTINCT"
}

// MarshalText encodes d as the synonym it stands for (DISTINCTROW, UNIQUE),
// or "" for DistinctPlain, the text SelectExtras.DistinctWord held before
// it became a DistinctSynonym, so JSON renderings of a tree are unchanged.
func (d DistinctSynonym) MarshalText() ([]byte, error) {
	if d == DistinctPlain {
		return []byte{}, nil
	}
	return []byte(d.Keyword()), nil
}

// UnmarshalText decodes the text MarshalText writes.
func (d *DistinctSynonym) UnmarshalText(text []byte) error {
	*d = DistinctSynonymOf(string(text))
	return nil
}

// HasClausesAfterWindow reports whether s has a clause that is written after
// its WINDOW clause: ORDER BY, LIMIT, OFFSET, FETCH, a trailing INTO, FOR,
// FOR JSON / XML, SETTINGS, OPTION (...), FORMAT, ROWS EXAMINED or
// PROCEDURE.
func (s *SelectStatement) HasClausesAfterWindow() bool {
	if s == nil {
		return false
	}
	if len(s.OrderBy) > 0 || s.HasLimit() || s.HasOffset() || s.Fetch != nil || s.For != nil || len(s.Settings) > 0 {
		return true
	}
	x := s.Extras
	if x == nil {
		return false
	}
	return x.Interpolate != nil || x.LimitBy != nil || (x.Into != nil && x.Into.Trailing) || x.ForOutput != nil ||
		len(x.QueryHints) > 0 || x.OutputFormat != "" || x.MySQL != nil
}

// EnsureMySQL returns s.Extras.MySQL, allocating it when it is absent.
func (s *SelectStatement) EnsureMySQL() *MySQLSelect {
	if s.Extras == nil {
		// One allocation for both: ROWS EXAMINED and PROCEDURE are most often
		// the only extra clause of a SELECT.
		both := &struct {
			extras SelectExtras
			mysql  MySQLSelect
		}{}
		both.extras.MySQL = &both.mysql
		s.Extras = &both.extras
		return s.Extras.MySQL
	}
	x := s.Extras
	if x.MySQL == nil {
		x.MySQL = &MySQLSelect{}
	}
	return x.MySQL
}

// EnsureExtras returns s.Extras, allocating it first when it is nil. Use it
// to set one of the SelectExtras clauses.
func (s *SelectStatement) EnsureExtras() *SelectExtras {
	if s.Extras == nil {
		s.Extras = &SelectExtras{}
	}
	return s.Extras
}

// IsZero reports whether no modifier is set.
func (m GroupByModifiers) IsZero() bool {
	return !m.All && !m.WithRollup && !m.WithCube && !m.WithTotals
}

// LimitByClause is the ClickHouse "LIMIT n [OFFSET m] BY expr, ..." clause,
// which keeps the first n rows of each group of Exprs. It may be followed by
// an ordinary LIMIT clause.
type LimitByClause struct {
	Count  Expression
	Offset Expression // nil when absent
	Exprs  []Expression
	// Comma reports the LIMIT offset, count BY ... spelling.
	Comma bool
}

func (l *LimitByClause) expressionNode()     {}
func (l LimitByClause) TokenLiteral() string { return "LIMIT" }

// Children returns Count, Offset (when present) and the BY expressions.
func (l LimitByClause) Children() []Node {
	nodes := make([]Node, 0, 2+len(l.Exprs))
	if l.Count != nil {
		nodes = append(nodes, l.Count)
	}
	if l.Offset != nil {
		nodes = append(nodes, l.Offset)
	}
	for _, e := range l.Exprs {
		if e != nil {
			nodes = append(nodes, e)
		}
	}
	return nodes
}

// InterpolateClause is the ClickHouse "INTERPOLATE [(col [AS expr], ...)]"
// clause that follows an ORDER BY ... WITH FILL list.
type InterpolateClause struct {
	Items []InterpolateItem
}

// InterpolateItem is one INTERPOLATE column with its optional expression.
type InterpolateItem struct {
	Column string
	Expr   Expression // nil when written without AS
}

func (c *InterpolateClause) expressionNode()     {}
func (c InterpolateClause) TokenLiteral() string { return "INTERPOLATE" }

// Children returns the item expressions.
func (c InterpolateClause) Children() []Node {
	nodes := make([]Node, 0, len(c.Items))
	for _, it := range c.Items {
		if it.Expr != nil {
			nodes = append(nodes, it.Expr)
		}
	}
	return nodes
}

// SelectInto kinds.
const (
	SelectIntoTable     = "TABLE"     // SELECT ... INTO new_table (SQL Server, PostgreSQL)
	SelectIntoVariables = "VARIABLES" // SELECT ... INTO @a, @b / :v (MySQL, MariaDB, Oracle PL/SQL)
	SelectIntoOutfile   = "OUTFILE"   // MySQL / MariaDB INTO OUTFILE 'file'
	SelectIntoDumpfile  = "DUMPFILE"  // MySQL / MariaDB INTO DUMPFILE 'file'
)

// SelectInto is the INTO clause of a SELECT statement.
//
//	SELECT * INTO #tmp FROM t                       -- Kind TABLE, Table "#tmp"
//	SELECT * INTO TEMP TABLE t2 FROM t              -- PostgreSQL, Temporary "TEMP", TableKeyword
//	SELECT a, b INTO @x, @y FROM t                  -- Kind VARIABLES
//	SELECT * FROM t INTO OUTFILE '/tmp/t.csv'       -- Kind OUTFILE, Trailing
//	    FIELDS TERMINATED BY ',' LINES TERMINATED BY '\n'
type SelectInto struct {
	Kind string
	// Table is the target table name (Kind TABLE), possibly qualified.
	Table string
	// SQL Server filegroup placement and the target delimiters.
	Filegroup  *SQLServerPlacement
	TableQuote NameQuote
	TableDots  NameDots
	// Temporary is the PostgreSQL TEMP / TEMPORARY / UNLOGGED modifier.
	Temporary string
	// TableKeyword records the optional PostgreSQL TABLE keyword.
	TableKeyword bool
	// Targets are the variables of Kind VARIABLES.
	Targets []Expression
	// BulkCollect marks the PL/SQL BULK COLLECT INTO variant.
	BulkCollect bool
	// File is the file name (a string literal) of Kind OUTFILE / DUMPFILE.
	File Expression
	// CharacterSet is the OUTFILE CHARACTER SET name.
	CharacterSet string
	// FieldsOptions / LinesOptions are the OUTFILE export options.
	FieldsOptions []IntoFileOption
	LinesOptions  []IntoFileOption
	// ColumnsKeyword preserves COLUMNS as the introducer for FieldsOptions.
	ColumnsKeyword bool
	// Trailing records that the clause was written after the FROM ...
	// clauses (MySQL), rather than right after the select list.
	Trailing bool
	// AndStdout, Append and Truncate are the ClickHouse INTO OUTFILE
	// modifiers AND STDOUT, APPEND and TRUNCATE.
	AndStdout bool
	Append    bool
	Truncate  bool
	// Compression and CompressionLevel are the ClickHouse INTO OUTFILE
	// COMPRESSION 'type' [LEVEL n] options; nil when absent.
	Compression      Expression
	CompressionLevel Expression
}

// OutfileFieldsKeyword is the spelling of the field section of INTO OUTFILE.
func (s *SelectInto) OutfileFieldsKeyword() string {
	if s.ColumnsKeyword {
		return "COLUMNS"
	}
	return "FIELDS"
}

func releaseSelectInto(in *SelectInto, mode releaseMode) {
	if in == nil {
		return
	}
	for _, t := range in.Targets {
		releaseExpression(t, mode)
	}
	releaseExpression(in.File, mode)
	for _, o := range in.FieldsOptions {
		releaseExpression(o.Value, mode)
	}
	for _, o := range in.LinesOptions {
		releaseExpression(o.Value, mode)
	}
}

// IntoFileOption is one OUTFILE export option such as TERMINATED BY ','.
// Option is one of TERMINATED BY, ENCLOSED BY, OPTIONALLY ENCLOSED BY,
// ESCAPED BY or STARTING BY.
type IntoFileOption struct {
	Option string
	Value  Expression
}

func (s *SelectInto) expressionNode()     {}
func (s SelectInto) TokenLiteral() string { return "INTO" }

// Children returns the variable targets, the file name and the option values.
func (s SelectInto) Children() []Node {
	nodes := make([]Node, 0, len(s.Targets)+1+len(s.FieldsOptions)+len(s.LinesOptions))
	for _, t := range s.Targets {
		if t != nil {
			nodes = append(nodes, t)
		}
	}
	if s.File != nil {
		nodes = append(nodes, s.File)
	}
	for _, o := range s.FieldsOptions {
		if o.Value != nil {
			nodes = append(nodes, o.Value)
		}
	}
	for _, o := range s.LinesOptions {
		if o.Value != nil {
			nodes = append(nodes, o.Value)
		}
	}
	if s.Compression != nil {
		nodes = append(nodes, s.Compression)
	}
	if s.CompressionLevel != nil {
		nodes = append(nodes, s.CompressionLevel)
	}
	return nodes
}

// ForOutputClause is the SQL Server FOR JSON / FOR XML / FOR BROWSE clause.
//
//	FOR JSON PATH, ROOT('orders'), INCLUDE_NULL_VALUES
//	FOR XML PATH('row'), ROOT('rows'), TYPE
type ForOutputClause struct {
	Kind    string     // JSON, XML or BROWSE
	Mode    string     // PATH, AUTO, RAW or EXPLICIT (empty for BROWSE)
	ModeArg Expression // PATH('row') / RAW('row') element name, or nil
	Options []ForOutputOption
}

// ForOutputOption is one option of a FOR JSON / FOR XML clause such as
// ROOT('x'), TYPE, ELEMENTS XSINIL or WITHOUT_ARRAY_WRAPPER.
type ForOutputOption struct {
	Name string
	Arg  Expression // ROOT('x') argument, or nil
}

func (f *ForOutputClause) expressionNode()     {}
func (f ForOutputClause) TokenLiteral() string { return "FOR" }

// Children returns the mode and option arguments.
func (f ForOutputClause) Children() []Node {
	var nodes []Node
	if f.ModeArg != nil {
		nodes = append(nodes, f.ModeArg)
	}
	for _, o := range f.Options {
		if o.Arg != nil {
			nodes = append(nodes, o.Arg)
		}
	}
	return nodes
}

// QueryHint is one SQL Server OPTION (...) query hint.
//
//	RECOMPILE                     -- Name "RECOMPILE"
//	MAXDOP 1                      -- Name "MAXDOP", Value 1
//	LABEL = 'x'                   -- Name "LABEL", Equals, Value 'x'
//	USE HINT ('A', 'B')           -- Name "USE HINT", Args
//	OPTIMIZE FOR (@p = 1, @q UNKNOWN)
//	OPTIMIZE FOR UNKNOWN          -- Name "OPTIMIZE FOR UNKNOWN"
//
// Name is one or more upper-case words separated by single spaces.
type QueryHint struct {
	Name    string
	Equals  bool
	Value   Expression
	HasArgs bool
	Args    []QueryHintArg
}

// QueryHintArg is one parenthesized argument of a query hint; Unknown marks
// the OPTIMIZE FOR (@p UNKNOWN) form.
type QueryHintArg struct {
	Expr    Expression
	Unknown bool
}

// The keyword sets of the new SELECT clauses. Renderers write a word only
// when it is one of these (any case), so a hand-built AST cannot inject SQL.
var (
	selectModifierKeywords = []string{
		"HIGH_PRIORITY", "STRAIGHT_JOIN", "SQL_SMALL_RESULT", "SQL_BIG_RESULT",
		"SQL_BUFFER_RESULT", "SQL_NO_CACHE", "SQL_CACHE", "SQL_CALC_FOUND_ROWS",
	}
	selectIntoTemporaryKeywords = []string{"TEMP", "TEMPORARY", "UNLOGGED"}
	intoFileOptionKeywords      = []string{
		"TERMINATED BY", "ENCLOSED BY", "OPTIONALLY ENCLOSED BY", "ESCAPED BY", "STARTING BY",
	}
	forOutputKindKeywords   = []string{"JSON", "XML", "BROWSE"}
	forOutputModeKeywords   = []string{"PATH", "AUTO", "RAW", "EXPLICIT"}
	forOutputOptionKeywords = []string{
		"ROOT", "INCLUDE_NULL_VALUES", "WITHOUT_ARRAY_WRAPPER", "TYPE", "ELEMENTS",
		"ELEMENTS XSINIL", "ELEMENTS ABSENT", "BINARY BASE64", "XMLDATA", "XMLSCHEMA",
	}
	joinStrictnessKeywords = []string{"ANY", "ALL", "ASOF", "SEMI", "ANTI", "POSITIONAL"}
	joinHintKeywords       = []string{"HASH", "LOOP", "MERGE", "REMOTE"}
)

// SelectModifierText returns s when it is a MySQL select modifier
// (SQL_CALC_FOUND_ROWS, STRAIGHT_JOIN, ...; any case) and "" otherwise.
func SelectModifierText(s string) string { return keywordOneOf(s, selectModifierKeywords) }

// SelectIntoTemporaryText returns s when it is TEMP, TEMPORARY or UNLOGGED
// (any case) and "" otherwise.
func SelectIntoTemporaryText(s string) string { return keywordOneOf(s, selectIntoTemporaryKeywords) }

// IntoFileOptionText returns s when it is an OUTFILE export option keyword
// (TERMINATED BY, ENCLOSED BY, ...; any case) and "" otherwise.
func IntoFileOptionText(s string) string { return keywordOneOf(s, intoFileOptionKeywords) }

// ForOutputKindText returns s when it is JSON, XML or BROWSE (any case) and
// "" otherwise.
func ForOutputKindText(s string) string { return keywordOneOf(s, forOutputKindKeywords) }

// ForOutputModeText returns s when it is PATH, AUTO, RAW or EXPLICIT (any
// case) and "" otherwise.
func ForOutputModeText(s string) string { return keywordOneOf(s, forOutputModeKeywords) }

// ForOutputOptionText returns s when it is a FOR JSON / FOR XML option name
// (ROOT, TYPE, INCLUDE_NULL_VALUES, ...; any case) and "" otherwise.
func ForOutputOptionText(s string) string { return keywordOneOf(s, forOutputOptionKeywords) }

// JoinStrictnessText returns s when it is a ClickHouse / Snowflake join
// strictness (ANY, ALL, ASOF, SEMI, ANTI; any case) and "" otherwise.
func JoinStrictnessText(s string) string { return keywordOneOf(s, joinStrictnessKeywords) }

// JoinHintText returns s when it is a SQL Server join hint (HASH, LOOP,
// MERGE, REMOTE; any case) and "" otherwise.
func JoinHintText(s string) string { return keywordOneOf(s, joinHintKeywords) }

// QueryHintNameText returns name when it is one or more words of letters,
// digits and underscores separated by single spaces (a query hint name such
// as RECOMPILE or OPTIMIZE FOR UNKNOWN), and "" otherwise.
func QueryHintNameText(name string) string {
	if name == "" {
		return ""
	}
	for w := range strings.SplitSeq(name, " ") {
		if w == "" || !isBareNameChars(w, false) {
			return ""
		}
	}
	return name
}

// FormatNameText returns name when it is a plain word usable as a ClickHouse
// FORMAT name (JSONEachRow, TabSeparated, Null, ...), and "" otherwise.
func FormatNameText(name string) string {
	if name == "" || !isBareNameChars(name, false) {
		return ""
	}
	return name
}

// HasLimit reports whether the statement has a LIMIT value in any form
// (integer, expression or ALL).
func (s *SelectStatement) HasLimit() bool {
	return s != nil && (s.Limit != nil || s.extrasRO().LimitExpr != nil || s.extrasRO().LimitAll)
}

// HasOffset reports whether the statement has an OFFSET value in any form.
func (s *SelectStatement) HasOffset() bool {
	return s != nil && (s.Offset != nil || s.extrasRO().OffsetExpr != nil)
}

// appendSelectExtChildren appends the expression children of the clauses
// declared in this file to children.
func (s *SelectStatement) appendSelectExtChildren(children []Node) []Node {
	x := s.extrasRO()
	if x.Into != nil {
		children = append(children, x.Into)
	}
	if d := s.duckDB(); d.Sample != nil {
		children = append(children, d.Sample)
	}
	if x.Interpolate != nil {
		children = append(children, x.Interpolate)
	}
	if x.LimitBy != nil {
		children = append(children, x.LimitBy)
	}
	if s.extrasRO().LimitExpr != nil {
		children = append(children, s.extrasRO().LimitExpr)
	}
	if s.extrasRO().OffsetExpr != nil {
		children = append(children, s.extrasRO().OffsetExpr)
	}
	children = x.MySQL.appendChildren(children)
	if x.ForOutput != nil {
		children = append(children, x.ForOutput)
	}
	for i := range x.QueryHints {
		h := &x.QueryHints[i]
		if h.Value != nil {
			children = append(children, h.Value)
		}
		for _, a := range h.Args {
			if a.Expr != nil {
				children = append(children, a.Expr)
			}
		}
	}
	return children
}

func (m *MySQLSelect) appendChildren(children []Node) []Node {
	if m == nil {
		return children
	}
	if m.RowsExamined != nil {
		children = append(children, m.RowsExamined)
	}
	if m.Procedure != nil {
		children = append(children, m.Procedure)
	}
	return children
}

// releaseSelectExt releases and clears the fields declared for the clauses
// in this file; releaseSelectStatement calls it.
func releaseSelectExt(stmt *SelectStatement, mode releaseMode) {
	if x := stmt.Extras; x != nil {
		releaseSelectExtras(x, mode)
		stmt.Extras = nil
	}
}

// releaseSelectExtras releases the expressions held by x.
func releaseSelectExtras(x *SelectExtras, mode releaseMode) {
	releaseExpression(x.LimitExpr, mode)
	releaseExpression(x.OffsetExpr, mode)
	if m := x.MySQL; m != nil {
		releaseExpression(m.RowsExamined, mode)
		if m.Procedure != nil {
			releaseExpression(m.Procedure, mode)
		}
	}
	if x.DuckDB != nil {
		releaseTableSample(x.DuckDB.Sample, mode)
	}
	releaseSelectInto(x.Into, mode)
	for _, a := range x.InterleavedArrayJoins() {
		releaseArrayJoin(a.Clause, mode)
	}
	if x.Interpolate != nil {
		for _, it := range x.Interpolate.Items {
			releaseExpression(it.Expr, mode)
		}
	}
	if x.LimitBy != nil {
		releaseExpression(x.LimitBy.Count, mode)
		releaseExpression(x.LimitBy.Offset, mode)
		for _, e := range x.LimitBy.Exprs {
			releaseExpression(e, mode)
		}
	}
	if x.ForOutput != nil {
		releaseExpression(x.ForOutput.ModeArg, mode)
		for _, o := range x.ForOutput.Options {
			releaseExpression(o.Arg, mode)
		}
	}
	for i := range x.QueryHints {
		releaseExpression(x.QueryHints[i].Value, mode)
		for _, a := range x.QueryHints[i].Args {
			releaseExpression(a.Expr, mode)
		}
	}
	*x = SelectExtras{}
}

// ─── rendering ───────────────────────────────────────────────────────────────

// writeSelectModifiers writes the MySQL select modifiers, each followed by a
// space. Unknown words are dropped.
func writeSelectModifiers(buf *bytes.Buffer, mods []string) {
	for _, m := range mods {
		if t := SelectModifierText(m); t != "" {
			buf.WriteString(t)
			buf.WriteByte(' ')
		}
	}
}

// writeTop writes a TOP clause followed by a space. The count keeps its
// parentheses when they were written, and always gets them when it is not a
// plain number (TOP (@n), TOP (SELECT ...)), which T-SQL requires.
func writeTop(buf *bytes.Buffer, t *TopClause) {
	if t == nil || t.Count == nil {
		return
	}
	buf.WriteString("TOP ")
	if TopNeedsParens(t) {
		buf.WriteByte('(')
		writeExpr(buf, t.Count)
		buf.WriteByte(')')
	} else {
		writeExpr(buf, t.Count)
	}
	if t.IsPercent {
		buf.WriteString(" PERCENT")
	}
	if t.WithTies {
		buf.WriteString(" WITH TIES")
	}
	buf.WriteByte(' ')
}

// TopNeedsParens reports whether a TOP count is written in parentheses: when
// it was parenthesized in the source, or when it is anything but a numeric
// literal.
func TopNeedsParens(t *TopClause) bool {
	if t == nil {
		return false
	}
	if t.Parenthesized {
		return true
	}
	lit, ok := t.Count.(*LiteralValue)
	if !ok {
		return true
	}
	switch v := lit.Value.(type) {
	case int, int64, int32, uint64, float64:
		return false
	case string:
		return !IsPlainNumberText(v)
	}
	return true
}

// writeSelectInto writes " INTO ..." (with a leading space).
func writeSelectInto(buf *bytes.Buffer, in *SelectInto) {
	if in == nil {
		return
	}
	if in.BulkCollect {
		buf.WriteString(" BULK COLLECT")
	}
	buf.WriteString(" INTO ")
	switch in.Kind {
	case SelectIntoVariables:
		writeExprList(buf, in.Targets)
	case SelectIntoOutfile, SelectIntoDumpfile:
		buf.WriteString(in.Kind)
		buf.WriteByte(' ')
		writeExpr(buf, in.File)
		if in.Kind == SelectIntoOutfile {
			if in.CharacterSet != "" {
				buf.WriteString(" CHARACTER SET ")
				writeName(buf, in.CharacterSet)
			}
			writeIntoFileOptions(buf, in.OutfileFieldsKeyword(), in.FieldsOptions)
			writeIntoFileOptions(buf, "LINES", in.LinesOptions)
			if in.AndStdout {
				buf.WriteString(" AND STDOUT")
			}
			if in.Append {
				buf.WriteString(" APPEND")
			}
			if in.Truncate {
				buf.WriteString(" TRUNCATE")
			}
			if in.Compression != nil {
				buf.WriteString(" COMPRESSION ")
				writeExpr(buf, in.Compression)
				if in.CompressionLevel != nil {
					buf.WriteString(" LEVEL ")
					writeExpr(buf, in.CompressionLevel)
				}
			}
		}
	default:
		if t := SelectIntoTemporaryText(in.Temporary); t != "" {
			buf.WriteString(t)
			buf.WriteByte(' ')
		}
		if in.TableKeyword {
			buf.WriteString("TABLE ")
		}
		if in.Filegroup == nil {
			writeQualifiedName(buf, in.Table)
		} else {
			in.writeSQLServerIntoTable(buf, DDLStyle{})
		}
	}
}

func writeIntoFileOptions(buf *bytes.Buffer, clause string, opts []IntoFileOption) {
	wrote := false
	for _, o := range opts {
		kw := IntoFileOptionText(o.Option)
		if kw == "" || o.Value == nil {
			continue
		}
		if !wrote {
			buf.WriteByte(' ')
			buf.WriteString(clause)
			wrote = true
		}
		buf.WriteByte(' ')
		buf.WriteString(kw)
		buf.WriteByte(' ')
		writeExpr(buf, o.Value)
	}
}

// writeGroupBy writes the GROUP BY clause including its modifiers.
func writeGroupBy(buf *bytes.Buffer, s *SelectStatement) {
	m := s.extrasRO().GroupByModifiers
	if len(s.GroupBy) == 0 && !m.All {
		if m.WithTotals {
			buf.WriteString(" WITH TOTALS")
		}
		return
	}
	buf.WriteString(" GROUP BY ")
	if m.Distinct {
		buf.WriteString("DISTINCT ")
	}
	if m.All {
		buf.WriteString("ALL")
	} else {
		writeExprList(buf, s.GroupBy)
	}
	switch {
	case m.WithRollup:
		buf.WriteString(" WITH ROLLUP")
	case m.WithCube:
		buf.WriteString(" WITH CUBE")
	}
	if m.WithTotals {
		buf.WriteString(" WITH TOTALS")
	}
}

// writeLimitValue writes the LIMIT count: Limit, else LimitExpr, else ALL.
func writeLimitValue(buf *bytes.Buffer, s *SelectStatement) {
	switch {
	case s.Limit != nil:
		writeInt(buf, int64(*s.Limit))
	case s.extrasRO().LimitExpr != nil:
		writeExpr(buf, s.extrasRO().LimitExpr)
	default:
		buf.WriteString("ALL")
	}
}

// writeOffsetValue writes the OFFSET value: Offset, else OffsetExpr.
func writeOffsetValue(buf *bytes.Buffer, s *SelectStatement) {
	if s.Offset != nil {
		writeInt(buf, int64(*s.Offset))
		return
	}
	writeExpr(buf, s.extrasRO().OffsetExpr)
}

// writeLimitOffset writes the LIMIT BY, LIMIT and OFFSET clauses. OFFSET
// keeps ROWS when it was written or when FETCH follows (OFFSET n ROWS FETCH
// ... is required by SQL Server, Oracle and MariaDB).
func writeLimitOffset(buf *bytes.Buffer, s *SelectStatement) {
	if lb := s.extrasRO().LimitBy; lb != nil && lb.Count != nil && len(lb.Exprs) > 0 {
		buf.WriteString(" LIMIT ")
		if lb.Comma && lb.Offset != nil {
			writeExpr(buf, lb.Offset)
			buf.WriteString(", ")
			writeExpr(buf, lb.Count)
		} else {
			writeExpr(buf, lb.Count)
		}
		if lb.Offset != nil && !lb.Comma {
			buf.WriteString(" OFFSET ")
			writeExpr(buf, lb.Offset)
		}
		buf.WriteString(" BY ")
		writeExprList(buf, lb.Exprs)
	}
	comma := s.extrasRO().LimitComma && s.HasLimit() && s.HasOffset()
	offsetFirst := s.extrasRO().OffsetFirst && s.HasLimit() && s.HasOffset() && !comma
	if offsetFirst {
		// PostgreSQL OFFSET m LIMIT n, in the order written.
		writeOffsetClause(buf, s)
	}
	if s.HasLimit() {
		buf.WriteString(" LIMIT ")
		if comma {
			// LIMIT offset, count, as written.
			writeOffsetValue(buf, s)
			buf.WriteString(", ")
		}
		writeLimitValue(buf, s)
		if d := s.duckDB(); d.PercentSign {
			buf.WriteByte('%')
		} else if d.LimitPercent {
			buf.WriteString(" PERCENT")
		}
		if s.extrasRO().LimitWithTies {
			buf.WriteString(" WITH TIES")
		}
	}
	if s.HasOffset() && !comma && !offsetFirst {
		writeOffsetClause(buf, s)
	}
	writeLimitTail(buf, s)
}

// writeOffsetClause writes " OFFSET value [ROWS]".
func writeOffsetClause(buf *bytes.Buffer, s *SelectStatement) {
	buf.WriteString(" OFFSET ")
	writeOffsetValue(buf, s)
	if s.extrasRO().OffsetRows || s.Fetch != nil {
		buf.WriteByte(' ')
		buf.WriteString(OffsetRowsKeyword(s))
	}
}

// writeLimitTail writes the MariaDB ROWS EXAMINED and MySQL PROCEDURE clauses
// that follow LIMIT.
func writeLimitTail(buf *bytes.Buffer, s *SelectStatement) {
	m := s.extrasRO().MySQL
	if m == nil {
		return
	}
	if m.RowsExamined != nil {
		buf.WriteString(" ROWS EXAMINED ")
		writeExpr(buf, m.RowsExamined)
	}
	if m.Procedure != nil {
		buf.WriteString(" PROCEDURE ")
		m.Procedure.writeSQL(buf)
	}
}

// writeForOutput writes " FOR JSON|XML|BROWSE ...".
func writeForOutput(buf *bytes.Buffer, f *ForOutputClause) {
	if f == nil {
		return
	}
	kind := ForOutputKindText(f.Kind)
	if kind == "" {
		return
	}
	buf.WriteString(" FOR ")
	buf.WriteString(kind)
	if mode := ForOutputModeText(f.Mode); mode != "" {
		buf.WriteByte(' ')
		buf.WriteString(mode)
		if f.ModeArg != nil {
			buf.WriteByte('(')
			writeExpr(buf, f.ModeArg)
			buf.WriteByte(')')
		}
	}
	for _, o := range f.Options {
		name := ForOutputOptionText(o.Name)
		if name == "" {
			continue
		}
		buf.WriteString(", ")
		buf.WriteString(name)
		if o.Arg != nil {
			buf.WriteByte('(')
			writeExpr(buf, o.Arg)
			buf.WriteByte(')')
		}
	}
}

// writeQueryHints writes " OPTION (hint, ...)".
func writeQueryHints(buf *bytes.Buffer, hints []QueryHint) {
	if len(hints) == 0 {
		return
	}
	buf.WriteString(" OPTION (")
	first := true
	for i := range hints {
		h := &hints[i]
		name := QueryHintNameText(h.Name)
		if name == "" {
			continue
		}
		if !first {
			buf.WriteString(", ")
		}
		first = false
		buf.WriteString(name)
		if h.Value != nil {
			if h.Equals {
				buf.WriteString(" = ")
			} else {
				buf.WriteByte(' ')
			}
			writeExpr(buf, h.Value)
		}
		if h.HasArgs {
			buf.WriteString(" (")
			for j, a := range h.Args {
				if j > 0 {
					buf.WriteString(", ")
				}
				writeExpr(buf, a.Expr)
				if a.Unknown {
					buf.WriteString(" UNKNOWN")
				}
			}
			buf.WriteByte(')')
		}
	}
	buf.WriteByte(')')
}

// writeFormat writes " FORMAT name" (ClickHouse).
func writeFormat(buf *bytes.Buffer, name string) {
	if n := FormatNameText(name); n != "" {
		buf.WriteString(" FORMAT ")
		buf.WriteString(n)
	}
}

// writeLockWait writes " WAIT n" for an Oracle / MariaDB lock timeout.
func writeLockWait(buf *bytes.Buffer, f *ForClause) {
	if f.Wait != nil {
		buf.WriteString(" WAIT ")
		writeExpr(buf, f.Wait)
	}
}

// JoinKeywordsText returns the keywords written between the left side and
// the joined table of a (non-comma) join, space-separated: "LEFT JOIN",
// "GLOBAL ANY LEFT JOIN", "ASOF JOIN", "INNER HASH JOIN", "CROSS APPLY",
// "STRAIGHT_JOIN". An unknown join type, strictness or hint is dropped.
func JoinKeywordsText(j *JoinClause) string {
	buf := getBuf()
	defer putBuf(buf)
	writeJoinKeywords(buf, j)
	return buf.String()
}

// writeJoinKeywords writes the JoinKeywordsText of j without allocating.
func writeJoinKeywords(buf *bytes.Buffer, j *JoinClause) {
	t := JoinTypeText(j.Type)
	if strings.EqualFold(t, "CROSS APPLY") {
		buf.WriteString("CROSS APPLY")
		return
	}
	if strings.EqualFold(t, "OUTER APPLY") {
		buf.WriteString("OUTER APPLY")
		return
	}
	if strings.EqualFold(j.Hint, "STRAIGHT_JOIN") {
		buf.WriteString("STRAIGHT_JOIN")
		return
	}
	if j.Global {
		buf.WriteString("GLOBAL ")
	}
	if t == "NATURAL" && (j.Strictness == "SEMI" || j.Strictness == "ANTI") {
		// DuckDB: NATURAL SEMI JOIN.
		buf.WriteString("NATURAL ")
		t = ""
	}
	if strictness := JoinStrictnessText(j.Strictness); strictness != "" && j.StrictnessAfter && t != "" {
		// LEFT SEMI JOIN, as written.
		buf.WriteString(t)
		buf.WriteByte(' ')
		writeUpperASCII(buf, strictness)
		buf.WriteByte(' ')
		t = ""
	} else if strictness != "" {
		writeUpperASCII(buf, strictness)
		buf.WriteByte(' ')
		// INNER is the default kind under a strictness, and Snowflake only
		// accepts a bare ASOF JOIN.
		if strings.EqualFold(t, "INNER") {
			t = ""
		}
	}
	if t != "" {
		buf.WriteString(t)
		buf.WriteByte(' ')
	}
	if j.Outer && t == "LEFT" {
		buf.WriteString("OUTER ")
	}
	if h := JoinHintText(j.Hint); h != "" {
		writeUpperASCII(buf, h)
		buf.WriteByte(' ')
	}
	buf.WriteString("JOIN")
}

// writeUpperASCII writes s upper-cased (ASCII only) without allocating.
func writeUpperASCII(buf *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf.WriteByte(c)
	}
}

// FetchRowsKeyword returns ROW for a FETCH clause without a count or with a
// count of 1 (FETCH FIRST ROW ONLY, FETCH NEXT 1 ROW ONLY) and ROWS
// otherwise; the two keywords mean the same.
func FetchRowsKeyword(f *FetchClause) string {
	if f == nil || (f.FetchValue == nil && f.FetchExpr == nil) || (f.FetchValue != nil && *f.FetchValue == 1) {
		return "ROW"
	}
	return "ROWS"
}

// OffsetRowsKeyword returns ROW for OFFSET 1 and ROWS otherwise; the two
// keywords mean the same.
func OffsetRowsKeyword(s *SelectStatement) string {
	if s != nil && s.Offset != nil && *s.Offset == 1 {
		return "ROW"
	}
	return "ROWS"
}

// OrderUsingOperatorText returns a validated PostgreSQL ORDER BY operator.
func OrderUsingOperatorText(op string) string {
	return postgresSortOperatorText(op)
}

// writeInterpolate writes " INTERPOLATE [(col [AS expr], ...)]".
func writeInterpolate(buf *bytes.Buffer, c *InterpolateClause) {
	if c == nil {
		return
	}
	buf.WriteString(" INTERPOLATE")
	if len(c.Items) == 0 {
		return
	}
	buf.WriteString(" (")
	for i, it := range c.Items {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeName(buf, it.Column)
		if it.Expr != nil {
			buf.WriteString(" AS ")
			writeExpr(buf, it.Expr)
		}
	}
	buf.WriteByte(')')
}

// DistinctKeyword returns the keyword that marks s DISTINCT as the source
// spelled it: DISTINCT, or its synonym DISTINCTROW (MySQL, MariaDB) or
// UNIQUE (Oracle).
func DistinctKeyword(s *SelectStatement) string {
	return s.extrasRO().DistinctWord.Keyword()
}
