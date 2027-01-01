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

// render.go - visitor-based SQL rendering for AST nodes.
// All formatting logic lives here; AST nodes are pure data (no Format methods).
// This follows the go/ast + go/printer separation pattern.

package formatter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// nodeFormatter holds state during a single rendering pass.
type nodeFormatter struct {
	opts           ast.FormatOptions
	sb             *strings.Builder
	depth          int
	expressionCase *expressionCase
}

func newNodeFormatter(opts ast.FormatOptions) *nodeFormatter {
	return &nodeFormatter{
		opts: opts,
		sb:   &strings.Builder{},
	}
}

// kw applies keyword casing to a keyword string.
func (f *nodeFormatter) kw(keyword string) string {
	switch f.opts.KeywordCase {
	case ast.KeywordUpper:
		return strings.ToUpper(keyword)
	case ast.KeywordLower:
		return strings.ToLower(keyword)
	default:
		return keyword
	}
}

// indentStr returns the current indentation string.
func (f *nodeFormatter) indentStr() string {
	if f.opts.IndentWidth == 0 {
		return ""
	}
	ch := " "
	if f.opts.IndentStyle == ast.IndentTabs {
		ch = "\t"
	}
	return strings.Repeat(ch, f.opts.IndentWidth*f.depth)
}

// clauseSep returns the separator between SQL clauses.
func (f *nodeFormatter) clauseSep() string {
	if f.opts.NewlinePerClause {
		return "\n" + f.indentStr()
	}
	return " "
}

func (f *nodeFormatter) result() string {
	return f.sb.String()
}

// ─── public rendering API ────────────────────────────────────────────────────

// FormatAST renders an AST. An unsupported target operator returns an empty
// string; use FormatASTChecked to receive the diagnostic.
func FormatAST(a *ast.AST, opts ast.FormatOptions) string {
	out, _ := FormatASTChecked(a, opts)
	return out
}

// FormatStatement renders a statement. If a target-dialect conversion is
// unsupported, it returns an empty string and discards the error. Use
// FormatStatementChecked whenever the result can carry a target dialect.
// An Oracle PL/SQL unit (see RequiresTerminator) always ends with ";".
func FormatStatement(s ast.Statement, opts ast.FormatOptions) string {
	out, _ := FormatStatementChecked(s, opts)
	return out
}

// EnsureStatementTerminator applies the full-AST termination rule to a rendered
// statement. Batch separators and empty statements never receive a semicolon.
func EnsureStatementTerminator(stmt ast.Statement, part string, addSemicolon bool) string {
	_, isBatch := stmt.(*ast.BatchSeparator)
	if addSemicolon && !isBatch && part != "" && !strings.HasSuffix(part, ";") {
		return part + ";"
	}
	return part
}

// ExecuteSlashStatement appends an Oracle execute command without adding a
// SQL statement terminator. PL/SQL units (see RequiresTerminator) retain the
// ";" that ends them.
func ExecuteSlashStatement(stmt ast.Statement, part string) string {
	return terminateLast(stmt, part, string(keywords.DialectOracle)) + "\n/"
}

// FormatExpression renders an expression. If a target-dialect conversion is
// unsupported, it returns an empty string and discards the error. Use
// FormatExpressionChecked whenever the result can carry a target dialect.
func FormatExpression(e ast.Expression, opts ast.FormatOptions) string {
	out, _ := FormatExpressionChecked(e, opts)
	return out
}

// formatASTTokens renders a full *ast.AST with the given options. In readable
// output (clause newlines) a statement kept as written (UtilityStatement) is
// laid out over its source lines when the tree's tokens are given; tokens may
// be nil.
func formatASTTokens(a *ast.AST, opts ast.FormatOptions, tokens []models.TokenWithSpan) string {
	if a == nil {
		return ""
	}
	var items []item
	if opts.NewlinePerClause && len(tokens) > 0 && hasUtilityStatement(a) {
		items = statementItems(a, tokens)
	}
	// A compact single statement needs neither the parts slice nor the join.
	// Keep source-spelling restoration and termination on the shared path.
	if len(a.Statements) == 1 && !opts.NewlinePerClause && len(a.Comments) == 0 &&
		(len(a.ExecuteSlash) == 0 || !a.ExecuteSlash[0]) {
		stmt := a.Statements[0]
		part := RestoreUnicodeIdentifiers(a, 0, formatStatement(stmt, opts), opts.Dialect)
		return terminateLast(stmt, EnsureStatementTerminator(stmt, part, opts.AddSemicolon), opts.Dialect)
	}
	parts := make([]string, 0, len(a.Statements))
	hasBatch := false
	for i, stmt := range a.Statements {
		statementOpts := opts
		if (i < len(a.ExecuteSlash) && a.ExecuteSlash[i]) || a.IsUnterminated(i) {
			statementOpts.AddSemicolon = false
		}
		part := RestoreUnicodeIdentifiers(a, i, layoutStatement(stmt, statementOpts), statementOpts.Dialect)
		if items != nil {
			part = layoutVerbatimStatement(a, items, i, part, tokens, statementOpts.Dialect, statementOpts.HostSyntax)
		}
		// Renderers that keep a statement as written (UtilityStatement and
		// the stmtSQL fallback) do not add the ";" themselves; without it the
		// next statement would be read back as part of their text.
		_, isBatch := stmt.(*ast.BatchSeparator)
		hasBatch = hasBatch || isBatch
		if i < len(a.ExecuteSlash) && a.ExecuteSlash[i] {
			part = ExecuteSlashStatement(stmt, part)
			hasBatch = true // execute commands also separate statements without a semicolon
		} else {
			// No ";" where the source has none between two statements: in
			// T-SQL one can change what the next words mean.
			part = EnsureStatementTerminator(stmt, part, statementOpts.AddSemicolon)
			if i == len(a.Statements)-1 || isBatchSeparator(a.Statements[i+1]) {
				// The separator below terminates every other statement; the
				// last one and the one before a GO line get none from it.
				part = terminateLastIn(stmt, part, opts.Dialect, len(a.Statements) > 1)
			}
		}
		parts = append(parts, part)
	}
	sep := ";\n"
	if opts.AddSemicolon {
		// Each statement now ends with ";"
		sep = "\n"
	}
	var result string
	if !hasBatch && !a.HasUnterminated() {
		result = strings.Join(parts, sep)
	} else {
		var joined strings.Builder
		for i, part := range parts {
			if i > 0 {
				_, prevBatch := a.Statements[i-1].(*ast.BatchSeparator)
				_, curBatch := a.Statements[i].(*ast.BatchSeparator)
				if prevBatch || curBatch || (i-1 < len(a.ExecuteSlash) && a.ExecuteSlash[i-1]) ||
					a.IsUnterminated(i-1) {
					// No ";" where the source had none.
					joined.WriteByte('\n')
				} else {
					joined.WriteString(sep)
				}
			}
			joined.WriteString(part)
		}
		result = joined.String()
	}

	// Emit preserved comments
	if len(a.Comments) > 0 {
		var leading, trailing []string
		for _, c := range a.Comments {
			if c.Inline {
				trailing = append(trailing, c.Text)
			} else {
				leading = append(leading, c.Text)
			}
		}
		var sb strings.Builder
		for _, lc := range leading {
			sb.WriteString(lc)
			sb.WriteString("\n")
		}
		sb.WriteString(result)
		for _, tc := range trailing {
			sb.WriteString(" ")
			sb.WriteString(tc)
		}
		result = sb.String()
	}

	return result
}

// FormatStatement renders a single AST statement with the given options.
// Returns "" for nil.
func formatStatement(s ast.Statement, opts ast.FormatOptions) string {
	// SQL() has the same compact spelling for these statements. Indentation
	// is irrelevant without clause newlines. Lowercase keywords, terminators,
	// and target-dialect rewrites still require the visitor renderer.
	if !opts.NewlinePerClause && !opts.AddSemicolon && opts.LineWidth == 0 &&
		opts.Dialect == "" && (opts.KeywordCase == ast.KeywordPreserve || opts.KeywordCase == ast.KeywordUpper) {
		switch s.(type) {
		case *ast.SelectStatement, *ast.InsertStatement, *ast.UpdateStatement, *ast.DeleteStatement:
			return stmtSQL(s)
		}
	}
	// SetOperation deliberately remains on the visitor path: its SQL() method
	// differs for nil operands.
	return formatStatementSlow(s, opts)
}

// formatStatementSlow is the visitor renderer, retained as the compact-path oracle.
func formatStatementSlow(s ast.Statement, opts ast.FormatOptions) string {
	if s == nil {
		return ""
	}
	switch v := s.(type) {
	case *ast.SelectStatement:
		return renderSelect(v, opts)
	case *ast.InsertStatement:
		return renderInsert(v, opts)
	case *ast.UpdateStatement:
		return renderUpdate(v, opts)
	case *ast.DeleteStatement:
		return renderDelete(v, opts)
	case *ast.CreateTableStatement:
		return renderCreateTable(v, opts)
	case *ast.SetOperation:
		return renderSetOperation(v, opts)
	case *ast.Values:
		if v != nil && v.With != nil {
			return renderPostgresWithValues(v, opts)
		}
		return stmtSQL(v)

	case *ast.TableQuery:
		return renderTableQuery(v, opts)
	case *ast.ParenthesizedQuery:
		return renderQueryWithOuterTail(v, opts)
	case *ast.RedshiftPolicyStatement:
		return renderStyled(v, opts)
	case *ast.RedshiftCreateModelStatement:
		return renderStyled(v, opts)
	case *ast.RedshiftIAMGrantStatement:
		return renderStyled(v, opts)
	case *ast.DatashareStatement:
		return renderStyled(v, opts)
	case *ast.CreateGroupStatement:
		return renderStyled(v, opts)
	case *ast.CancelStatement:
		return renderStyled(v, opts)
	case *ast.ParallelWithStatement:
		return renderStyled(v, opts)
	case *ast.CallStatement:
		if v.ModelMethod != nil {
			f := newNodeFormatter(opts)
			return f.kw("CALL") + " " + f.exprSQL(v.ModelMethod)
		}
		return v.SQL()
	case *ast.SnowflakeShowTablesStatement:
		return renderStyled(v, opts)
	case *ast.CreateSemanticViewStatement:
		return renderStyled(v, opts)
	case *ast.FlowStatement:
		return renderStyled(v, opts)
	case *ast.CommentStatement:
		return renderStyled(v, opts)
	case *ast.AnonymousProcedureStatement:
		return renderStyled(v, opts)
	case *ast.PipeQuery:
		return renderPipeQuery(v, opts)
	case *ast.AlterTableStatement: //nolint:staticcheck // AlterTableStatement kept for backward compatibility
		return renderAlterTable(v, opts)
	case *ast.AlterStatement:
		return renderAlterStatement(v, opts)
	case *ast.CreateIndexStatement:
		return renderCreateIndex(v, opts)
	case *ast.CreateViewStatement:
		return renderCreateView(v, opts)
	case *ast.CreateMaterializedViewStatement:
		return renderCreateMaterializedView(v, opts)
	case *ast.RefreshMaterializedViewStatement:
		return renderRefreshMaterializedView(v, opts)
	case *ast.DropStatement:
		return renderDrop(v, opts)
	case *ast.TruncateStatement:
		return renderTruncate(v, opts)
	case *ast.MergeStatement:
		return renderMerge(v, opts)
	case *ast.CreateSequenceStatement:
		return renderCreateSequence(v, opts)
	case *ast.AlterSequenceStatement:
		return renderAlterSequence(v, opts)
	case *ast.DropSequenceStatement:
		return renderDropSequence(v, opts)
	case *ast.ShowStatement:
		return renderShow(v, opts)
	case *ast.DescribeStatement:
		return renderDescribe(v, opts)
	case *ast.ExplainStatement:
		return renderExplain(v, opts)
	case *ast.PreparedExecuteStatement:
		return renderStyled(v, opts)
	case *ast.UnsupportedStatement:
		return renderUnsupported(v, opts)
	case *ast.ProcedureStatement:
		return renderStyled(v, opts)
	case *ast.DeclareStatement:
		if v.BigQuery {
			return renderStyled(v, opts)
		}
		return stmtSQL(v)
	case *ast.CreateRoutineStatement:
		if v.BigQuery != nil {
			return renderStyled(v, opts)
		}
		return renderTSQLBlock(v, opts)
	case *ast.BlockStatement, *ast.TryCatchStatement, *ast.IfStatement, *ast.WhileStatement:
		return renderTSQLBlock(v, opts)
	case *ast.CreateTableFunctionStatement:
		return renderStyled(v, opts)
	case *ast.CreateWorkloadStatement, *ast.CreateResourceStatement, *ast.ClickHouseExecuteAsStatement:
		return renderStyled(v.(styledStatement), opts)
	case *ast.ModelOptionsStatement:
		return renderStyled(v, opts)
	case *ast.UndropSchemaStatement:
		return renderStyled(v, opts)
	case *ast.SignalStatement:
		return renderStyled(v, opts)
	case *ast.GetDiagnosticsStatement:
		return renderStyled(v, opts)
	case *ast.CloneStatement:
		return renderStyled(v, opts)
	case *ast.ImportTableStatement:
		return renderStyled(v, opts)
	case *ast.AlterInstanceStatement:
		return renderStyled(v, opts)
	case *ast.SymmetricKeyStatement:
		return renderStyled(v, opts)
	case *ast.SendStatement:
		return renderStyled(v, opts)
	case *ast.ReceiveStatement:
		return renderStyled(v, opts)
	case *ast.ConversationTimerStatement:
		return renderStyled(v, opts)
	case *ast.CopyIntoStatement:
		return renderStyled(v, opts)
	case *ast.CreateTriggerStatement:
		return renderStyled(v, opts)
	case *ast.CreateTaskStatement:
		return renderStyled(v, opts)
	case *ast.PivotStatement:
		return renderPivot(v, opts)
	case *ast.MaterializedViewLogStatement:
		return renderStyled(v, opts)
	case *ast.AlterCompileStatement:
		return renderStyled(v, opts)
	default:
		// Fallback to SQL() for unrecognized statement types
		return stmtSQL(s)
	}
}

// FormatExpression renders an AST expression with the given options.
// Returns "" for nil.
func formatExpression(e ast.Expression, opts ast.FormatOptions) string {
	if e == nil {
		return ""
	}
	if opts.KeywordCase == ast.KeywordLower {
		return formatLowerExpression(e, opts)
	}
	switch v := e.(type) {
	case *ast.CaseExpression:
		return renderCase(v, opts)
	case *ast.BetweenExpression:
		return renderBetween(v, opts)
	case *ast.InExpression:
		return renderIn(v, opts)
	case *ast.ExistsExpression:
		return renderExists(v, opts)
	case *ast.SubqueryExpression:
		return renderSubquery(v, opts)
	default:
		if opts.KeywordCase == ast.KeywordLower {
			return newNodeFormatter(opts).exprSQL(e)
		}
		return exprSQL(e)
	}
}

// ─── statement renderers ─────────────────────────────────────────────────────

// writeFromClause writes the FROM clause of s with its joins.
func writeFromClause(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	if duckDBSelect(s).TableWord {
		sb.WriteString(f.kw("TABLE"))
	} else {
		sb.WriteString(f.kw("FROM"))
	}
	sb.WriteString(" ")
	froms := make([]string, len(s.From))
	for i := range s.From {
		froms[i] = tableRefSQL(&s.From[i], f)
	}
	sb.WriteString(strings.Repeat("(", ast.JoinOpenParens(s.Joins)))
	sb.WriteString(strings.Join(froms, ", "))
	if arrays := selectExtras(s).InterleavedArrayJoins(); len(arrays) > 0 {
		writeInterleavedJoins(sb, s.Joins, arrays, f)
		return
	}
	for i := range s.Joins {
		if !s.Joins[i].Comma {
			sb.WriteString(f.clauseSep())
		}
		sb.WriteString(joinSQL(&s.Joins[i], f))
	}
}

func renderSelect(s *ast.SelectStatement, opts ast.FormatOptions) string {
	if s == nil {
		return ""
	}

	// Dialect normalization: work on a shallow copy so the original AST is not mutated.
	stmt := *s
	s = &stmt
	if retargets(opts) {
		normalizeSelectForDialect(s, opts.Dialect)
	}

	f := newNodeFormatter(opts)
	sb := f.sb
	// Most rendered SELECTs are under 128 bytes; one up-front allocation
	// replaces the builder's 8-16-32-64-128 growth steps.
	sb.Grow(128)

	x := selectExtras(s)
	withFirst := x.WithBeforeParens && s.With != nil
	if withFirst {
		// WITH c AS (...) (SELECT ...)
		sb.WriteString(renderWith(s.With, f))
		sb.WriteString(f.clauseSep())
	}
	for i := x.OuterParens + x.Parens; i > 0; i-- {
		sb.WriteByte('(')
	}
	if s.With != nil && !withFirst {
		sb.WriteString(renderWith(s.With, f))
		sb.WriteString(f.clauseSep())
	}

	duck := duckDBSelect(s)
	if s.FromFirst && len(s.From) > 0 {
		writeFromClause(sb, s, f)
		if !duck.NoSelect {
			sb.WriteString(f.clauseSep())
		}
	}
	if !duck.NoSelect {
		writeSelectClause(sb, s, f)
	}

	if into := selectExtras(s).Into; into != nil && !into.Trailing {
		sb.WriteString(" ")
		sb.WriteString(selectIntoSQL(into, f))
	}

	if !s.FromFirst && len(s.From) > 0 {
		sb.WriteString(f.clauseSep())
		writeFromClause(sb, s, f)
	}

	// ClickHouse writes SAMPLE with the table expression, before ARRAY JOIN.
	if sample := ast.SampleExpressionSQL(s.Sample, f.kw); sample != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(sample)
	}

	if s.ArrayJoin != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(arrayJoinSQL(s.ArrayJoin, f))
	}

	if s.PrewhereClause != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("PREWHERE"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(s.PrewhereClause, opts))
	}

	if s.Where != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("WHERE"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(s.Where, opts))
	}

	// START WITH, CONNECT BY
	writeHierarchical(sb, s, f)

	if gb := groupBySQL(s, f); gb != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(gb)
	}

	if s.Having != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("HAVING"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(s.Having, opts))
	}

	if duck.WindowFirst {
		writeWindowClause(sb, s, f)
	}

	// QUALIFY, MODEL
	writeQualifyModel(sb, s, f)

	if !duck.WindowFirst {
		writeWindowClause(sb, s, f)
	}
	if sample := ast.UsingSampleSQL(s, f.kw); sample != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(sample)
	}

	// (SELECT ...) ORDER BY x: the clauses below follow the parentheses.
	for i := x.Parens; i > 0; i-- {
		sb.WriteByte(')')
	}

	if len(s.OrderBy) > 0 {
		sb.WriteString(f.clauseSep())
		if selectExtras(s).OrderSiblings {
			sb.WriteString(f.kw("ORDER SIBLINGS BY"))
		} else {
			sb.WriteString(f.kw("ORDER BY"))
		}
		sb.WriteString(" ")
		sb.WriteString(f.orderBySQL(s.OrderBy))
	}
	if interp := selectExtras(s).Interpolate; interp != nil {
		sb.WriteString(interpolateSQL(interp, f))
	}

	// LIMIT BY, LIMIT, OFFSET
	writeLimitOffsetClauses(sb, s, f)

	if s.Fetch != nil {
		sb.WriteString(fetchSQL(s.Fetch, f))
	}

	if into := selectExtras(s).Into; into != nil && into.Trailing {
		sb.WriteString(f.clauseSep())
		sb.WriteString(selectIntoSQL(into, f))
	}

	if s.For != nil {
		sb.WriteString(forSQL(s.For, f))
	}

	// FOR JSON/XML, SETTINGS, OPTION (...), FORMAT
	writeSelectEpilogue(sb, s, f)
	for i := x.OuterParens; i > 0; i-- {
		sb.WriteByte(')')
	}

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

// writeSelectClause writes SELECT [DISTINCT] and the select list.
func writeSelectClause(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	sb.WriteString(f.kw("SELECT"))
	if len(s.Columns) == 0 && s.Pos.Line != 0 {
		if selectExtras(s).DistinctWord == ast.SelectAllRows {
			sb.WriteString(" ")
			sb.WriteString(f.kw("ALL"))
		}
		return
	}
	sb.WriteString(" ")

	if mode := s.Privacy.String(); mode != "" {
		sb.WriteString(f.kw("WITH " + mode))
		if len(s.Settings) > 0 {
			sb.WriteString(f.kw(" OPTIONS ("))
			for i := range s.Settings {
				if i > 0 {
					sb.WriteString(", ")
				}
				sb.WriteString(s.Settings[i].SQL())
			}
			sb.WriteByte(')')
		}
		sb.WriteByte(' ')
	}
	if len(s.DistinctOnColumns) > 0 {
		sb.WriteString(f.kw("DISTINCT ON"))
		sb.WriteString(" (")
		sb.WriteString(f.exprListSQL(s.DistinctOnColumns))
		sb.WriteString(") ")
	} else if s.Distinct {
		sb.WriteString(f.kw(ast.DistinctKeyword(s)))
		sb.WriteString(" ")
	}

	// MySQL select modifiers and TOP, between SELECT [DISTINCT] and columns.
	writeSelectPrologue(sb, s, f)

	sb.WriteString(selectColumnsForDialect(s.Columns, f))
}

// writeWindowClause writes the WINDOW clause on its own line.
func writeWindowClause(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	if len(s.Windows) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("WINDOW"))
		sb.WriteString(" ")
		wins := make([]string, len(s.Windows))
		for i := range s.Windows {
			wins[i] = ast.QuoteNameWith(s.Windows[i].Name, f.nq(s.Windows[i].NameQuote)) + " " + f.kw("AS") + " (" + f.windowSpecSQL(&s.Windows[i]) + ")"
		}
		sb.WriteString(strings.Join(wins, ", "))
	}
}

// duckDBSelect returns the DuckDB parts of a SELECT for reading.
func duckDBSelect(s *ast.SelectStatement) ast.DuckDBSelect {
	if s.Extras == nil || s.Extras.DuckDB == nil {
		return ast.DuckDBSelect{}
	}
	return *s.Extras.DuckDB
}

// mysqlSelect returns the MySQL parts of a SELECT for reading.
func mysqlSelect(s *ast.SelectStatement) ast.MySQLSelect {
	if s.Extras == nil || s.Extras.MySQL == nil {
		return ast.MySQLSelect{}
	}
	return *s.Extras.MySQL
}

// dialectTable returns the single-dialect forms of a table for reading.
func dialectTable(t *ast.TableReference) ast.DialectTable {
	if d := t.DialectModifiers().Dialect; d != nil {
		return *d
	}
	return ast.DialectTable{}
}

// normalizeSelectForDialect converts generic LIMIT/OFFSET fields into
// dialect-specific AST fields (TOP for SQL Server, FETCH for Oracle) on a
// shallow copy of the statement. This keeps the rendering code simple —
// each clause renderer only handles its own field.
func normalizeSelectForDialect(s *ast.SelectStatement, dialect string) {
	normalizeLimitForDialect(s, dialect)
}

func renderInsert(i *ast.InsertStatement, opts ast.FormatOptions) string {
	if i == nil {
		return ""
	}
	if insertExtras(i).MultiTable != nil {
		// Oracle INSERT ALL / FIRST: rendered on one line by the AST.
		if opts.AddSemicolon {
			return i.SQL() + ";"
		}
		return i.SQL()
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	if i.With != nil {
		sb.WriteString(renderWith(i.With, f))
		sb.WriteString(f.clauseSep())
	}

	writeInsertHead(sb, f, i)
	sb.WriteString(ast.InsertBySQL(i, f.kw))
	if hints := insertExtras(i).TableHints; len(hints) > 0 {
		sb.WriteString(f.kw(" WITH ("))
		for i, h := range hints {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(ast.TableHintSQL(h, f.kw))
		}
		sb.WriteByte(')')
	}

	// MySQL INSERT ... SET form: Columns[k] = Values[0][k].
	setForm := i.SetSyntax && i.Query == nil && len(i.Columns) > 0 &&
		len(i.Values) == 1 && len(i.Values[0]) == len(i.Columns)

	if (len(i.Columns) > 0 || i.EmptyColumnList) && !setForm {
		sb.WriteString(" (")
		sb.WriteString(ast.ColumnRefListSQL(i.Columns))
		sb.WriteString(")")
	}

	if !setForm {
		writeDMLOutput(sb, f, i.Output, insertExtras(i).OutputInto)
		writeInsertBeforeSource(sb, f, i)
	}

	if setForm {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("SET"))
		sb.WriteString(" ")
		sets := make([]string, len(i.Columns))
		for k, col := range i.Columns {
			sets[k] = ast.ColumnRefSQL(col) + " " + ast.InsertSetOperator(insertExtras(i).SetColons, k) + " " + f.exprSQL(i.Values[0][k])
		}
		sb.WriteString(strings.Join(sets, ", "))
	} else if exec := insertExtras(i).Exec; exec != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw(exec.Keyword))
		sb.WriteString(strings.TrimPrefix(exec.SQL(), exec.Keyword))
	} else if i.Query != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(formatStatement(i.Query, nestedOpts(opts)))
	} else if len(i.Values) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw(ast.InsertValuesKeyword(insertExtras(i).SingularValue)))
		sb.WriteString(" ")
		rowOpen := "("
		if insertExtras(i).ValuesRow {
			rowOpen = f.kw("ROW") + "("
		}
		rows := make([]string, len(i.Values))
		for idx, row := range i.Values {
			vals := make([]string, len(row))
			for j, v := range row {
				vals[j] = f.exprSQL(v)
			}
			rows[idx] = rowOpen + strings.Join(vals, ", ") + ")"
			if insertExtras(i).ValuesParam {
				rows[idx] = strings.Join(vals, ", ")
			}
		}
		sb.WriteString(strings.Join(rows, ", "))
	} else if i.DefaultValues {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("DEFAULT VALUES"))
	}
	writeInsertAfterSource(sb, f, i)

	if i.OnConflict != nil {
		sb.WriteString(onConflictSQL(i.OnConflict, f))
		for _, oc := range insertExtras(i).MoreConflicts {
			sb.WriteString(onConflictSQL(oc, f))
		}
	}

	if i.OnDuplicateKey != nil && len(i.OnDuplicateKey.Updates) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("ON DUPLICATE KEY UPDATE"))
		sb.WriteString(" ")
		upds := make([]string, len(i.OnDuplicateKey.Updates))
		for k, u := range i.OnDuplicateKey.Updates {
			op, value := ast.SplitAssignment(u.Value)
			upds[k] = ast.ColumnRefSQL(u.Column) + " " + op + " " + f.exprSQL(value)
		}
		sb.WriteString(strings.Join(upds, ", "))
	}

	writeInsertTail(sb, f, i)

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

func renderUpdate(u *ast.UpdateStatement, opts ast.FormatOptions) string {
	if u == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	if u.With != nil {
		sb.WriteString(renderWith(u.With, f))
		sb.WriteString(f.clauseSep())
	}

	x := dmlExtras(u.Extras)
	sb.WriteString(f.kw("UPDATE"))
	sb.WriteString(" ")
	writeDMLModifiers(sb, f, x.Modifiers)
	writeDMLTop(sb, f, x.Top)
	writeDMLTargets(sb, f, x, u.TableName, u.TableNameQuote, u.TableNameDots(), u.Alias, u.AliasQuote)
	if len(u.From) == 0 {
		writeDMLJoins(sb, f, x.Joins)
	}

	sb.WriteString(f.clauseSep())
	sb.WriteString(f.kw("SET"))
	sb.WriteString(" ")
	upds := make([]string, len(u.Assignments))
	for i, upd := range u.Assignments {
		if w, ok := upd.Value.(*ast.WriteExpression); ok {
			upds[i] = ast.ColumnRefSQL(upd.Column) + w.SQL()
			continue
		}
		op, value := ast.SplitAssignment(upd.Value)
		upds[i] = ast.ColumnRefSQL(upd.Column) + " " + op + " " + f.exprSQL(value)
	}
	sb.WriteString(strings.Join(upds, ", "))
	writeDMLOutput(sb, f, x.Output, x.OutputInto)

	if len(u.From) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("FROM"))
		sb.WriteString(" ")
		froms := make([]string, len(u.From))
		for i := range u.From {
			froms[i] = tableRefSQL(&u.From[i], f)
		}
		sb.WriteString(strings.Join(froms, ", "))
		writeDMLJoins(sb, f, x.Joins)
	}

	if u.Where != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("WHERE"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(u.Where, opts))
	}
	writeDMLOrderLimit(sb, f, x)
	writeReturning(sb, f, u.Returning, x.ReturningInto, x.ReturningAliases)

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

func renderDelete(d *ast.DeleteStatement, opts ast.FormatOptions) string {
	if d == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	if d.With != nil {
		sb.WriteString(renderWith(d.With, f))
		sb.WriteString(f.clauseSep())
	}

	x := dmlExtras(d.Extras)
	sb.WriteString(f.kw("DELETE"))
	sb.WriteString(" ")
	writeDMLModifiers(sb, f, x.Modifiers)
	writeDMLTop(sb, f, x.Top)
	if !d.NoFrom && (len(d.From) == 0 || x.SQLServerHints != nil || x.OutputInto != nil && x.OutputInto.Following != nil) {
		sb.WriteString(f.kw("FROM"))
		sb.WriteString(" ")
	}
	writeDMLTargets(sb, f, x, d.TableName, d.TableNameQuote, d.TableNameDots(), d.Alias, d.AliasQuote)
	if opts := x.ClickHouseDelete; opts != nil && opts.OnCluster != nil {
		sb.WriteString(f.kw(" ON CLUSTER "))
		sb.WriteString(f.exprSQL(opts.OnCluster))
	}
	if ext := x.ClickHouseDelete; ext != nil && (ext.PartitionExpr != nil || ext.PartitionMode == ast.CHPartitionAll) {
		sb.WriteString(ast.ClickHousePartitionSQL(ext.PartitionExpr, ext.PartitionMode, f.ddlStyle()))
	}
	if x.IndexedBy != "" {
		sb.WriteString(f.kw(" INDEXED BY "))
		sb.WriteString(ast.QuoteTableAliasWith(x.IndexedBy, f.nq(x.IndexQuote)))
	}
	var history ast.DeleteHistoryOptions
	if x.History != nil {
		history = *x.History
	}
	if len(history.Partitions) > 0 {
		sb.WriteString(" ")
		sb.WriteString(f.kw("PARTITION"))
		sb.WriteString(" (")
		for i, partition := range history.Partitions {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.exprSQL(partition))
		}
		sb.WriteByte(')')
	}
	if d.BeforeSystemTime != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("BEFORE SYSTEM_TIME"))
		sb.WriteString(" ")
		if history.BeforeSystemTimeUnit != "" {
			sb.WriteString(f.kw(history.BeforeSystemTimeUnit))
			sb.WriteString(" ")
		}
		sb.WriteString(f.exprSQL(d.BeforeSystemTime))
	}
	writeDMLOutput(sb, f, x.Output, x.OutputInto)

	if len(d.From) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("FROM"))
		sb.WriteString(" ")
		froms := make([]string, len(d.From))
		for i := range d.From {
			froms[i] = tableRefSQL(&d.From[i], f)
		}
		sb.WriteString(strings.Join(froms, ", "))
	}

	if len(d.Using) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("USING"))
		sb.WriteString(" ")
		usings := make([]string, len(d.Using))
		for i := range d.Using {
			usings[i] = tableRefSQL(&d.Using[i], f)
		}
		sb.WriteString(strings.Join(usings, ", "))
	}
	writeDMLJoins(sb, f, x.Joins)

	if d.Where != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("WHERE"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(d.Where, opts))
	}
	writeDMLOrderLimit(sb, f, x)
	writeReturning(sb, f, d.Returning, x.ReturningInto, x.ReturningAliases)

	if ext := x.ClickHouseDelete; ext != nil && len(ext.Settings) > 0 {
		writeStatementSettings(f, ext.Settings)
	}
	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

func renderCreateTable(c *ast.CreateTableStatement, opts ast.FormatOptions) string {
	return renderCreateTableStmt(c, opts)
}

// renderPipeQuery renders a pipe query with one step per clause
// separator: FROM t, then |> WHERE a > 1, then |> LIMIT 10.
func renderPipeQuery(q *ast.PipeQuery, opts ast.FormatOptions) string {
	if q == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.PipeQuerySQL(q, ast.PipeStyle{
		DDLStyle:    f.ddlStyle(),
		TableRef:    func(t *ast.TableReference) string { return tableRefSQL(t, f) },
		Join:        func(j *ast.JoinClause) string { return joinSQL(j, f) },
		With:        func(w *ast.WithClause) string { return renderWith(w, f) },
		Columns:     func(list []ast.Expression) string { return selectColumnsForDialect(list, f) },
		OrderBy:     f.orderBySQL,
		Window:      f.windowSpecSQL,
		ArrayJoin:   func(a *ast.ArrayJoinClause) string { return arrayJoinSQL(a, f) },
		Interpolate: func(c *ast.InterpolateClause) string { return interpolateSQL(c, f) },
	}))
	return f.finishDDL()
}

func renderSetOperation(s *ast.SetOperation, opts ast.FormatOptions) string {
	if s == nil {
		return ""
	}
	if s.Parens > 0 || s.OuterParens > 0 {
		return renderParenthesizedSetOperation(s, opts)
	}
	return renderSetOperationChain(s, opts, true)
}

// renderParenthesizedSetOperation renders a set operation written in
// parentheses as a whole, as in "(A UNION B) ORDER BY x", with the
// parentheses where the source had them (SetOperation.Parens and
// OuterParens).
func renderParenthesizedSetOperation(s *ast.SetOperation, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	sb := f.sb
	if with, body := ast.HoistParensWith(s); with != nil {
		sb.WriteString(renderWith(with, f))
		sb.WriteString(f.clauseSep())
		s = body
	}
	for i := s.OuterParens + s.Parens; i > 0; i-- {
		sb.WriteByte('(')
	}
	sb.WriteString(renderSetOperationChain(s, nestedOpts(opts), false))
	for i := s.Parens; i > 0; i-- {
		sb.WriteByte(')')
	}
	writeSetOperationTail(f, s.Tail, opts)
	for i := s.OuterParens; i > 0; i-- {
		sb.WriteByte(')')
	}
	if opts.AddSemicolon {
		sb.WriteString(";")
	}
	return f.result()
}

// renderSetOperationChain renders s without the parentheses recorded in
// Parens and OuterParens, and with its Tail only when withTail is set.
func renderSetOperationChain(s *ast.SetOperation, opts ast.FormatOptions, withTail bool) string {
	// A WITH clause that scopes over the whole operation but would end up
	// inside the parentheses of a left operand is written before the chain.
	if with, body := ast.HoistLeadingWith(s, opts.Dialect); with != nil {
		f := newNodeFormatter(opts)
		f.sb.WriteString(renderWith(with, f))
		f.sb.WriteString(f.clauseSep())
		f.sb.WriteString(renderSetOperationBody(body, opts, withTail))
		return f.result()
	}
	return renderSetOperationBody(s, opts, withTail)
}

func renderSetOperationBody(s *ast.SetOperation, opts ast.FormatOptions, withTail bool) string {
	f := newNodeFormatter(opts)
	sb := f.sb
	inner := nestedOpts(opts)

	// A chain such as a UNION b UNION c parses into a left-deep tree. Walk
	// down the left spine and render the levels innermost first into one
	// builder, so the output is produced in time linear in its length
	// rather than re-copying the rendered left side at every level. The
	// result is identical to rendering each level as
	// render(Left) + sep + op + sep + render(Right), with operands rendered
	// without ";" and a single ";" after the whole chain when AddSemicolon
	// is set.
	spine := []*ast.SetOperation{s}
	for {
		last := spine[len(spine)-1]
		if ast.SetOperandNeedsParens(last, false, opts.Dialect) {
			// A parenthesized left operand is rendered whole, in parentheses.
			break
		}
		left, ok := last.Left.(*ast.SetOperation)
		if !ok || left == nil || left.Parens > 0 || left.OuterParens > 0 {
			// A left operand with parentheses of its own is rendered whole.
			break
		}
		spine = append(spine, left)
	}

	if innermost := spine[len(spine)-1]; innermost.Left != nil {
		if ast.SetOperandNeedsParens(innermost, false, opts.Dialect) {
			sb.WriteString("(")
			sb.WriteString(formatStatement(innermost.Left, inner))
			sb.WriteString(")")
		} else {
			sb.WriteString(formatStatement(innermost.Left, inner))
		}
	}
	for _, level := range slices.Backward(spine) {

		sb.WriteString(f.clauseSep())
		// The operator is UNION, EXCEPT or INTERSECT; anything else can only
		// come from a hand-built AST and is written as UNION followed by the
		// double-quoted text, which fails to parse (see ast.SetOperatorSQL).
		op, known := ast.SetOperationKeyword(level, opts.Dialect)
		if known {
			op = f.kw(op)
		}
		sb.WriteString(op)
		sb.WriteString(ast.SetMatchColumnsSQL(level.ColumnMatch, f.ddlStyle()))
		sb.WriteString(f.clauseSep())
		if level.Right != nil {
			if ast.SetOperandNeedsParens(level, true, opts.Dialect) {
				sb.WriteString("(")
				sb.WriteString(formatStatement(level.Right, inner))
				sb.WriteString(")")
			} else {
				sb.WriteString(formatStatement(level.Right, inner))
			}
		}
	}
	if withTail {
		writeSetOperationTail(f, s.Tail, opts)
	}
	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

// writeSetOperationTail writes the ORDER BY / LIMIT / OFFSET / FETCH of a
// whole set operation (SetOperation.Tail) to f.
func writeSetOperationTail(f *nodeFormatter, t *ast.QueryTail, opts ast.FormatOptions) {
	if t == nil {
		return
	}
	sb := f.sb
	view := t.Select()
	// A set tail cannot use TOP, and SQL Server OFFSET/FETCH needs
	// ORDER BY. Keep unsupported LIMIT visible for direct formatting;
	// Transpile rejects this case before rendering.
	if retargets(opts) && (opts.Dialect != "sqlserver" || len(view.OrderBy) > 0) {
		normalizeSelectForDialect(view, opts.Dialect)
	}
	if len(view.OrderBy) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("ORDER BY"))
		sb.WriteString(" ")
		sb.WriteString(f.orderBySQL(view.OrderBy))
	}
	writeLimitOffsetClauses(sb, view, f)
	if view.Fetch != nil {
		sb.WriteString(fetchSQL(view.Fetch, f))
	}
	if t.Into != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(selectIntoSQL(t.Into, f))
	}
	if len(t.Settings) > 0 || t.OutputFormat != "" {
		writeSelectEpilogue(sb, view, f)
	}
}

func renderTableQuery(q *ast.TableQuery, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	for i := int32(0); i < q.Parens; i++ {
		f.sb.WriteByte('(')
	}
	f.sb.WriteString(f.kw("TABLE "))
	f.sb.WriteString(ast.QuoteQualifiedNameDots(q.Table.Name, f.nq(q.Table.Quote), q.Table.NameDots()))
	writeSetOperationTail(f, q.Tail, opts)
	for i := int32(0); i < q.Parens; i++ {
		f.sb.WriteByte(')')
	}
	if opts.AddSemicolon {
		f.sb.WriteByte(';')
	}
	return f.result()
}

func renderQueryWithOuterTail(q *ast.ParenthesizedQuery, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	for i := int32(0); i <= q.OuterParens; i++ {
		f.sb.WriteByte('(')
	}
	f.sb.WriteString(formatStatement(q.Body, nestedOpts(opts)))
	f.sb.WriteByte(')')
	writeSetOperationTail(f, q.Tail, opts)
	for i := int32(0); i < q.OuterParens; i++ {
		f.sb.WriteByte(')')
	}
	if opts.AddSemicolon {
		f.sb.WriteByte(';')
	}
	return f.result()
}

func renderAlterTable(a *ast.AlterTableStatement, opts ast.FormatOptions) string { //nolint:staticcheck // AlterTableStatement kept for backward compatibility
	if a == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(f.kw("ALTER TABLE"))
	sb.WriteString(" ")
	sb.WriteString(ast.QuoteQualifiedName(a.Table))

	for i, action := range a.Actions {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw(ast.AlterTableActionText(action.Type)))
		if action.ColumnDef != nil {
			sb.WriteString(" ")
			sb.WriteString(columnDefSQL(action.ColumnDef))
		} else if action.Constraint != nil {
			sb.WriteString(" ")
			sb.WriteString(tableConstraintSQL(action.Constraint))
		} else if action.ColumnName != "" {
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteColumnName(action.ColumnName))
		}
	}

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

func renderCreateIndex(c *ast.CreateIndexStatement, opts ast.FormatOptions) string {
	return renderCreateIndexStmt(c, opts)
}

func renderCreateView(c *ast.CreateViewStatement, opts ast.FormatOptions) string {
	return renderCreateViewStmt(c, opts)
}

func renderCreateMaterializedView(c *ast.CreateMaterializedViewStatement, opts ast.FormatOptions) string {
	return renderCreateMaterializedViewStmt(c, opts)
}

func renderRefreshMaterializedView(r *ast.RefreshMaterializedViewStatement, opts ast.FormatOptions) string {
	if r == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(f.kw("REFRESH MATERIALIZED VIEW"))
	sb.WriteString(" ")
	if r.Concurrently {
		sb.WriteString(f.kw("CONCURRENTLY"))
		sb.WriteString(" ")
	}
	sb.WriteString(ast.QuoteQualifiedNameDots(r.Name, f.nq(r.NameQuote), r.NameDots()))

	if mode := r.DependencyMode.String(); mode != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw(mode))
	}

	if r.WithData != nil {
		sb.WriteString(f.clauseSep())
		if *r.WithData {
			sb.WriteString(f.kw("WITH DATA"))
		} else {
			sb.WriteString(f.kw("WITH NO DATA"))
		}
	}

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

func renderDrop(d *ast.DropStatement, opts ast.FormatOptions) string {
	return renderDropStmt(d, opts)
}

func renderTruncate(t *ast.TruncateStatement, opts ast.FormatOptions) string {
	return renderTruncateStmt(t, opts)
}

func renderMerge(m *ast.MergeStatement, opts ast.FormatOptions) string {
	if m == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	if m.With != nil {
		sb.WriteString(renderWith(m.With, f))
		sb.WriteString(f.clauseSep())
	}

	sb.WriteString(f.kw("MERGE "))
	writeDMLTop(sb, f, m.Top)
	sb.WriteString(f.kw("INTO"))
	sb.WriteString(" ")
	sb.WriteString(tableRefSQL(&m.TargetTable, f))
	if m.TargetAlias != "" {
		sb.WriteString(" ")
		if m.TargetAliasAS {
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
		}
		sb.WriteString(ast.QuoteTableAliasWith(m.TargetAlias, f.nq(m.TargetAliasQuote)))
	}

	sb.WriteString(f.clauseSep())
	sb.WriteString(f.kw("USING"))
	sb.WriteString(" ")
	sb.WriteString(tableRefSQL(&m.SourceTable, f))
	if m.SourceAlias != "" {
		sb.WriteString(" ")
		if m.SourceAliasAS {
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
		}
		sb.WriteString(ast.QuoteTableAliasWith(m.SourceAlias, f.nq(m.SourceAliasQuote)))
		sb.WriteString(ast.TableColumnAliasesSQLWith(&m.SourceTable, f.nq))
	}

	sb.WriteString(f.clauseSep())
	if using := ast.MergeUsingSQL(m, f.kw); using != "" {
		sb.WriteString(using)
	} else {
		sb.WriteString(f.kw("ON"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(m.OnCondition))
	}

	if m.RemoveDuplicates {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("REMOVE DUPLICATES"))
	}
	for _, when := range m.WhenClauses {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("WHEN"))
		sb.WriteString(" ")
		switch when.Type {
		case "MATCHED":
			sb.WriteString(f.kw("MATCHED"))
		case "NOT_MATCHED":
			sb.WriteString(f.kw("NOT MATCHED"))
		case "NOT_MATCHED_BY_SOURCE":
			sb.WriteString(f.kw("NOT MATCHED BY SOURCE"))
		case "NOT_MATCHED_BY_TARGET":
			sb.WriteString(f.kw("NOT MATCHED BY TARGET"))
		default:
			// An unknown kind is left out: "WHEN  THEN" does not parse.
			sb.WriteString(f.kw(ast.MergeWhenText(when.Type)))
		}
		if when.Condition != nil {
			sb.WriteString(" ")
			sb.WriteString(f.kw("AND"))
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(when.Condition))
		}
		sb.WriteString(" ")
		sb.WriteString(f.kw("THEN"))

		if when.Action != nil {
			sb.WriteString(" ")
			if all := ast.DuckDBMergeActionSQL(when.Action, f.kw); all != "" {
				sb.WriteString(all)
				continue
			}
			if a := when.Action; a.AllColumns && a.By == "NAME" && (a.ActionType == "UPDATE" || a.ActionType == "INSERT") {
				sb.WriteString(f.kw(a.ActionType + " ALL BY NAME"))
				continue
			}
			switch when.Action.ActionType {
			case "UPDATE":
				sb.WriteString(f.kw("UPDATE"))
				sb.WriteString(" ")
				sb.WriteString(f.kw("SET"))
				sb.WriteString(" ")
				sets := make([]string, len(when.Action.SetClauses))
				for i, sc := range when.Action.SetClauses {
					op, value := ast.SplitAssignment(sc.Value)
					sets[i] = sc.TargetSQL(f.nq) + " " + op + " " + f.exprSQL(value)
				}
				sb.WriteString(strings.Join(sets, ", "))
			case "DELETE":
				sb.WriteString(f.kw("DELETE"))
			case "INSERT":
				sb.WriteString(f.kw("INSERT"))
				if when.Action.InsertRow {
					sb.WriteString(" ")
					sb.WriteString(f.kw("ROW"))
				} else if when.Action.DefaultValues {
					sb.WriteString(" ")
					sb.WriteString(f.kw("DEFAULT VALUES"))
				} else {
					if len(when.Action.Columns) > 0 {
						sb.WriteString(" (")
						if len(when.Action.InsertColumnRefs) != 0 {
							sb.WriteString(when.Action.QualifiedInsertColumnsSQL(f.nq))
						} else {
							sb.WriteString(f.quoteColumnNamesWith(when.Action.Columns, when.Action.ColumnQuotes))
						}
						sb.WriteString(")")
					}
					if mode := when.Action.Overriding.String(); mode != "" {
						sb.WriteByte(' ')
						sb.WriteString(f.kw("OVERRIDING " + mode + " VALUE"))
					}
					if len(when.Action.Values) > 0 {
						sb.WriteString(" ")
						sb.WriteString(f.kw("VALUES"))
						sb.WriteString(" (")
						vals := make([]string, len(when.Action.Values))
						for i, v := range when.Action.Values {
							vals[i] = f.exprSQL(v)
						}
						sb.WriteString(strings.Join(vals, ", "))
						sb.WriteString(")")
					}
				}
			default:
				sb.WriteString(f.kw(ast.MergeActionText(when.Action.ActionType)))
			}
			writeMergeActionWhere(sb, f, when.Action)
		}
	}
	writeMergeTail(sb, f, m)

	if opts.AddSemicolon {
		sb.WriteString(";")
	}

	return f.result()
}

// ─── expression renderers ─────────────────────────────────────────────────────

func renderCase(c *ast.CaseExpression, opts ast.FormatOptions, context ...*expressionCase) string {
	if c == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(f.kw("CASE"))
	if c.Value != nil {
		sb.WriteString(" ")
		sb.WriteString(formatExpressionChild(c.Value, opts, context...))
	}
	for _, when := range c.WhenClauses {
		sb.WriteString(" ")
		sb.WriteString(f.kw("WHEN"))
		sb.WriteString(" ")
		sb.WriteString(formatExpressionChild(when.Condition, opts, context...))
		sb.WriteString(" ")
		sb.WriteString(f.kw("THEN"))
		sb.WriteString(" ")
		sb.WriteString(formatExpressionChild(when.Result, opts, context...))
	}
	if c.ElseClause != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("ELSE"))
		sb.WriteString(" ")
		sb.WriteString(formatExpressionChild(c.ElseClause, opts, context...))
	}
	sb.WriteString(" ")
	sb.WriteString(f.kw("END"))

	return f.result()
}

func renderBetween(b *ast.BetweenExpression, opts ast.FormatOptions, context ...*expressionCase) string {
	if b == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(formatExpressionChild(b.Expr, opts, context...))
	sb.WriteString(" ")
	if b.Not {
		sb.WriteString(f.kw("NOT"))
		sb.WriteString(" ")
	}
	sb.WriteString(f.kw("BETWEEN"))
	sb.WriteString(" ")
	switch strings.ToUpper(b.Symmetry) {
	case "SYMMETRIC":
		sb.WriteString(f.kw("SYMMETRIC"))
		sb.WriteString(" ")
	case "ASYMMETRIC":
		sb.WriteString(f.kw("ASYMMETRIC"))
		sb.WriteString(" ")
	}
	sb.WriteString(formatExpressionChild(b.Lower, opts, context...))
	sb.WriteString(" ")
	sb.WriteString(f.kw("AND"))
	sb.WriteString(" ")
	sb.WriteString(formatExpressionChild(b.Upper, opts, context...))

	return f.result()
}

func renderIn(i *ast.InExpression, opts ast.FormatOptions, context ...*expressionCase) string {
	if i == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(formatExpressionChild(i.Expr, opts, context...))
	sb.WriteString(" ")
	if i.Global {
		sb.WriteString(f.kw("GLOBAL"))
		sb.WriteString(" ")
	}
	if i.Not {
		sb.WriteString(f.kw("NOT"))
		sb.WriteString(" ")
	}
	sb.WriteString(f.kw("IN"))
	if i.Bare && i.Subquery == nil {
		// SQLite "a IN tbl": no parentheses around the table reference.
		sb.WriteString(" ")
		if len(context) == 0 {
			sb.WriteString(f.exprListSQL(i.List))
		} else {
			for idx, e := range i.List {
				if idx > 0 {
					sb.WriteString(", ")
				}
				sb.WriteString(formatExpressionChild(e, opts, context...))
			}
		}
		return f.result()
	}
	sb.WriteString(" (")
	if i.Subquery != nil {
		sb.WriteString(formatStatement(i.Subquery, nestedOpts(opts)))
	} else {
		parts := make([]string, len(i.List))
		for idx, e := range i.List {
			parts[idx] = formatExpressionChild(e, opts, context...)
		}
		sb.WriteString(strings.Join(parts, ", "))
	}
	sb.WriteString(")")

	return f.result()
}

func renderExists(e *ast.ExistsExpression, opts ast.FormatOptions) string {
	if e == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(f.kw("EXISTS"))
	sb.WriteString(" (")
	sb.WriteString(formatStatement(e.Subquery, nestedOpts(opts)))
	sb.WriteString(")")

	return f.result()
}

func renderSubquery(s *ast.SubqueryExpression, opts ast.FormatOptions) string {
	if s == nil {
		return ""
	}
	if s.Bare {
		return formatStatement(s.Subquery, nestedOpts(opts))
	}
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString("(")
	sb.WriteString(formatStatement(s.Subquery, nestedOpts(opts)))
	sb.WriteString(")")

	return f.result()
}

// ─── internal helpers ─────────────────────────────────────────────────────────

// nestedOpts returns opts for rendering a statement nested inside another
// one (CTE body, IN/EXISTS/scalar subquery, set-operation operand, or the
// query of INSERT ... SELECT / CREATE [MATERIALIZED] VIEW). Only the
// outermost statement is terminated, so AddSemicolon is cleared (#602).
func nestedOpts(opts ast.FormatOptions) ast.FormatOptions {
	opts.AddSemicolon = false
	return opts
}

// renderWith renders a WITH clause using the given nodeFormatter context.
func renderWith(w *ast.WithClause, f *nodeFormatter) string {
	if w == nil {
		return ""
	}
	sb := &strings.Builder{}
	sb.WriteString(f.kw("WITH"))
	sb.WriteString(" ")
	if w.Recursive {
		sb.WriteString(f.kw("RECURSIVE"))
		sb.WriteString(" ")
	}
	if w.Prefix != nil {
		sb.WriteString(w.SQLServerPrefix(f.kw))
	}
	if w.Declarations != "" {
		sb.WriteString(w.Declarations)
		if len(w.CTEs) > 0 {
			sb.WriteString(" ")
		}
	}
	ctes := make([]string, len(w.CTEs))
	for i, cte := range w.CTEs {
		ctes[i] = cteSQL(cte, f)
	}
	sb.WriteString(strings.Join(ctes, ", "))
	return sb.String()
}

// exprSQL returns the SQL() output for an expression, or its token literal.
func exprSQL(e ast.Expression) string {
	if e == nil {
		return ""
	}
	if s, ok := e.(interface{ SQL() string }); ok {
		return s.SQL()
	}
	return e.TokenLiteral()
}

// stmtSQL returns the SQL() output for a statement, or its token literal.
func stmtSQL(s ast.Statement) string {
	if s == nil {
		return ""
	}
	if sq, ok := s.(interface{ SQL() string }); ok {
		return sq.SQL()
	}
	return s.TokenLiteral()
}

// exprListSQL renders a comma-separated list of expressions.
func exprListSQL(exprs []ast.Expression) string {
	parts := make([]string, len(exprs))
	for i, e := range exprs {
		parts[i] = exprSQL(e)
	}
	return strings.Join(parts, ", ")
}

// orderBySQL renders ORDER BY expressions.
func orderBySQL(orders []ast.OrderByExpression) string {
	parts := make([]string, len(orders))
	for i, o := range orders {
		s := exprSQL(o.Expression)
		if op := ast.OrderUsingOperatorText(o.UsingOperator); op != "" {
			s += " USING " + op
		} else if !o.Ascending {
			s += " DESC"
		} else if o.ExplicitAsc {
			s += " ASC"
		}
		if o.NullsFirst != nil {
			if *o.NullsFirst {
				s += " NULLS FIRST"
			} else {
				s += " NULLS LAST"
			}
		}
		if o.Collate != nil {
			s += " COLLATE " + exprSQL(o.Collate)
		}
		if w := o.WithFill; w != nil {
			s += " WITH FILL"
			if w.From != nil {
				s += " FROM " + exprSQL(w.From)
			}
			if w.To != nil {
				s += " TO " + exprSQL(w.To)
			}
			if w.Step != nil {
				s += " STEP " + exprSQL(w.Step)
			}
			if w.Staleness != nil {
				s += " STALENESS " + exprSQL(w.Staleness)
			}
		}
		parts[i] = s
	}
	return strings.Join(parts, ", ")
}

// tableRefSQL renders a TableReference. The formatter is threaded through
// so PIVOT/UNPIVOT/FOR/IN/AS/LATERAL keywords honor the caller's case policy.
func tableRefSQL(t *ast.TableReference, f *nodeFormatter) string {
	var sb strings.Builder
	if t.Lateral {
		sb.WriteString(f.kw("LATERAL"))
		sb.WriteString(" ")
	}
	if g := ast.TableRefJoinGroup(t); g != nil {
		if g.ODBC {
			sb.WriteString(f.kw("{ OJ "))
		} else if !g.Unwrapped {
			sb.WriteString("(")
		}
		sb.WriteString(strings.Repeat("(", ast.JoinOpenParens(g.Joins)))
		for i := range g.Tables {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(tableRefSQL(&g.Tables[i], f))
		}
		for i := range g.Joins {
			if !g.Joins[i].Comma {
				sb.WriteString(" ")
			}
			sb.WriteString(joinSQL(&g.Joins[i], f))
		}
		if g.ODBC {
			sb.WriteString(" }")
		} else if !g.Unwrapped {
			sb.WriteString(")")
		}
	} else {
		if t.Subquery != nil {
			sb.WriteString("(")
			sb.WriteString(tableSubqueryForDialect(t.Subquery, f))
			sb.WriteString(")")
		} else if rows := ast.RowsFromSQL(t, f.kw); rows != "" {
			sb.WriteString(rows)
		} else if t.TableFunc != nil {
			sb.WriteString(f.tableFuncSQL(t))
			if t.WithOrdinality {
				sb.WriteString(" ")
				sb.WriteString(f.kw("WITH ORDINALITY"))
			}
		} else if t.SetSubquery != nil {
			sb.WriteString("(")
			sb.WriteString(tableSubqueryForDialect(t.SetSubquery, f))
			sb.WriteString(")")
		} else if m := t.DialectModifiers(); m.Values != nil {
			if !m.ValuesBare {
				sb.WriteString("(")
			}
			sb.WriteString(f.kw("VALUES"))
			sb.WriteString(strings.TrimPrefix(m.Values.SQL(), "VALUES"))
			if !m.ValuesBare {
				sb.WriteString(")")
			}
		} else if d := dialectTable(t); d.Pipe != nil {
			sb.WriteString("(")
			sb.WriteString(tableSubqueryForDialect(d.Pipe, f))
			sb.WriteString(")")
		} else if d.Query != nil {
			if source, ok := d.Query.(*ast.RedshiftUnpivotSource); ok {
				sb.WriteString(f.kw("UNPIVOT "))
				sb.WriteString(f.exprSQL(source.Path))
			} else {
				sb.WriteString("(")
				sb.WriteString(tableSubqueryForDialect(d.Query, f))
				sb.WriteString(")")
			}
		} else if d.File {
			sb.WriteString(ast.DuckDBFileSQL(t.Name))
		} else if d.StageLocation != nil {
			sb.WriteString(d.StageLocation.RenderSQL(f.ddlStyle()))
		} else if x := d.SQLServer; x != nil && (x.Method != nil || x.Predict != nil) {
			if x.Method != nil {
				sb.WriteString(f.exprSQL(x.Method))
			} else {
				sb.WriteString(x.Predict.PredictSQL(f.ddlStyle(), func(r *ast.TableReference) string { return tableRefSQL(r, f) }))
			}
		} else {
			if t.Only {
				sb.WriteString(f.kw("ONLY"))
				sb.WriteString(" ")
				if d.OnlyParenthesized {
					sb.WriteByte('(')
				}
			}
			if m.UnpivotObject {
				sb.WriteString(f.kw("UNPIVOT "))
			}
			if m.FlowResult && ast.ValidFlowResult(t.Name) {
				sb.WriteString(t.Name)
			} else {
				sb.WriteString(ast.QuoteQualifiedNameDots(t.Name, f.nq(t.NameQuote), t.NameDots()))
			}
			if t.Only && d.OnlyParenthesized {
				sb.WriteByte(')')
			}
			sb.WriteString(ast.TableRefNameSuffixSQL(t))
		}
	}
	if x := t.SQLServerSource(); x != nil && len(x.Schema) > 0 {
		sb.WriteString(x.RowsetSchemaSQL(f.ddlStyle()))
	}
	sb.WriteString(ast.TableRefPreAliasSQL(t, f.kw))
	if t.Alias != "" && !ast.TableAliasFollowsClause(t) {
		sb.WriteString(" ")
		switch {
		case f.oracleTarget():
			sb.WriteString(f.oracleTableAlias(t))
		case f.opts.SourceDialect != "" && retargets(f.opts) && !t.AliasQuote.HasParts() && namequote.IsEngineReserved(t.Alias, keywords.SQLDialect(f.opts.Dialect)) && f.opts.Dialect != string(keywords.DialectGeneric):
			// The source dialect takes the word as a bare alias; the target
			// takes it delimited only.
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteTableAliasWith(t.Alias, f.nq(t.AliasQuote.WithPart(0))))
		case !t.AliasAS && !ast.TableAliasNeedsAS(t.Alias, f.nq(t.AliasQuote)) &&
			(t.AliasQuote.HasParts() || !retargets(f.opts) || !namequote.TableAliasNeedsAS(t.Alias, keywords.SQLDialect(f.opts.Dialect))):
			sb.WriteString(ast.QuoteTableAliasWith(t.Alias, f.nq(t.AliasQuote)))
		default:
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteTableAliasWith(t.Alias, f.nq(t.AliasQuote)))
		}
		sb.WriteString(ast.TableColumnAliasesSQLWith(t, f.nq))
	} else if t.ColumnAliases != nil && t.ColumnAliases.AnonymousRecord {
		sb.WriteString(" ")
		sb.WriteString(f.kw("AS"))
		sb.WriteString(" ")
		sb.WriteString(ast.TableColumnAliasesSQLWith(t, f.nq))
	} else {
		sb.WriteString(ast.TableRefSourceAliasSQLWith(t, f.nq))
	}
	sb.WriteString(ast.TableRefPostAliasSQL(t, f.kw))
	// SQL Server table hints follow the alias and precede PIVOT/UNPIVOT (#604).
	if len(t.TableHints) > 0 && !t.SQLServerHintsBeforeAlias() {
		sb.WriteString(" ")
		if !t.DialectModifiers().HintsNoWith {
			sb.WriteString(f.kw("WITH"))
			sb.WriteString(" ")
		}
		sb.WriteString("(")
		for i, h := range t.TableHints {
			if i > 0 {
				sb.WriteString(", ")
			}
			// Hint keywords honor the keyword case policy; anything else
			// (only possible in a hand-built AST) is double-quoted.
			sb.WriteString(ast.TableHintSQL(h, f.kw))
		}
		sb.WriteString(")")
	}
	sb.WriteString(ast.PivotSQL(t.Pivot, f.kw))
	sb.WriteString(ast.UnpivotSQL(t.Unpivot, f.kw))
	sb.WriteString(ast.MatchRecognizeSQL(t.MatchRecognize, f.kw))
	if t.Alias != "" && ast.TableAliasFollowsClause(t) {
		// PIVOT/UNPIVOT aliases conventionally use AS to avoid ambiguity
		// with the closing paren of the clause; Oracle rejects it.
		sb.WriteString(" ")
		if f.oracleTarget() {
			sb.WriteString(f.oracleTableAlias(t))
		} else {
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteTableAliasWith(t.Alias, f.nq(t.AliasQuote)))
		}
		sb.WriteString(ast.TableColumnAliasesSQLWith(t, f.nq))
	}
	return sb.String()
}

// oracleTarget reports whether the output is for Oracle, which rejects AS
// before a table alias (ORA-03048) anywhere a table alias can appear.
func (f *nodeFormatter) oracleTarget() bool {
	return strings.EqualFold(f.opts.Dialect, "oracle")
}

// oracleTableAlias returns t's alias for Oracle output, which never writes
// AS before it. A bare word that would start a PIVOT, UNPIVOT or QUALIFY
// clause (ast.TableAliasNeedsAS) is written delimited in upper case: Oracle
// folds unquoted names to upper case, so it names the same alias.
func (f *nodeFormatter) oracleTableAlias(t *ast.TableReference) string {
	if ast.TableAliasNeedsAS(t.Alias, f.nq(t.AliasQuote)) {
		return `"` + strings.ToUpper(t.Alias) + `"`
	}
	return ast.QuoteTableAliasWith(t.Alias, f.nq(t.AliasQuote))
}

// joinSQL renders a JOIN clause.
func joinSQL(j *ast.JoinClause, f *nodeFormatter) string {
	var sb strings.Builder
	if j.Comma {
		sb.WriteString(", ")
		sb.WriteString(tableRefSQL(&j.Right, f))
		sb.WriteString(strings.Repeat(")", int(j.CloseParens)))
		return sb.String()
	}
	// An unknown join type is dropped, leaving a plain JOIN.
	sb.WriteString(joinKeywordsSQL(j, f))
	sb.WriteString(" ")
	sb.WriteString(tableRefSQL(&j.Right, f))
	if j.MatchCondition != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("MATCH_CONDITION"))
		sb.WriteString(" (")
		sb.WriteString(f.exprSQL(j.MatchCondition))
		sb.WriteString(")")
	}
	if len(j.Using) > 0 {
		sb.WriteString(" ")
		sb.WriteString(f.kw("USING"))
		sb.WriteString(" (")
		for i, u := range j.Using {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.exprSQL(u))
		}
		sb.WriteString(")")
		if m := j.Right.ColumnAliases; m != nil && m.UsingAlias != "" {
			sb.WriteString(f.kw(" AS "))
			sb.WriteString(ast.QuoteTableAliasWith(m.UsingAlias, f.nq(m.UsingAliasQuote)))
		}
	} else if j.Condition != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("ON"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(j.Condition))
	}
	sb.WriteString(strings.Repeat(")", int(j.CloseParens)))
	return sb.String()
}

// windowSpecSQL renders the inside of a WINDOW definition's parentheses. The
// definition name (w.Name) is written by the caller as "name AS (...)"; only
// the base window it refines (w.BaseWindow) is written here.
func windowSpecSQL(w *ast.WindowSpec) string {
	var parts []string
	if w.BaseWindow != "" {
		parts = append(parts, ast.QuoteNameWith(w.BaseWindow, w.BaseWindowQuote))
	}
	if len(w.PartitionBy) > 0 {
		parts = append(parts, "PARTITION BY "+exprListSQL(w.PartitionBy))
	}
	if len(w.OrderBy) > 0 {
		parts = append(parts, "ORDER BY "+orderBySQL(w.OrderBy))
	}
	if w.FrameClause != nil {
		parts = append(parts, windowFrameSQL(w.FrameClause))
	}
	return strings.Join(parts, " ")
}

// windowFrameSQL renders a window frame clause.
func windowFrameSQL(f *ast.WindowFrame) string {
	var s string
	unit := ast.FrameUnitText(f.Type)
	if f.End != nil {
		s = fmt.Sprintf("%s BETWEEN %s AND %s", unit, frameBoundSQL(&f.Start), frameBoundSQL(f.End))
	} else {
		s = fmt.Sprintf("%s %s", unit, frameBoundSQL(&f.Start))
	}
	if ex := ast.FrameExcludeText(f.Exclude); ex != "" {
		s += " EXCLUDE " + ex
	}
	return s
}

// frameBoundSQL renders a window frame bound. A numeric bound keeps its offset
// in Value (e.g. Value=2, Type="PRECEDING"); CURRENT ROW and the UNBOUNDED
// forms carry no Value.
func frameBoundSQL(b *ast.WindowFrameBound) string {
	if b.Value != nil {
		return exprSQL(b.Value) + " " + ast.FrameBoundText(b.Type)
	}
	return ast.FrameBoundText(b.Type)
}

// fetchSQL renders a FETCH clause, respecting keyword casing from the nodeFormatter.
func fetchSQL(fc *ast.FetchClause, f *nodeFormatter) string {
	var sb strings.Builder
	if fc.OffsetValue != nil {
		fmt.Fprintf(&sb, " %s %d %s", f.kw("OFFSET"), *fc.OffsetValue, f.kw("ROWS"))
	}
	fetchType := ast.FetchTypeText(fc.FetchType)
	if fc.Approx {
		fetchType = "APPROX " + fetchType
	}
	fmt.Fprintf(&sb, " %s %s", f.kw("FETCH"), f.kw(fetchType))
	if fc.FetchValue != nil {
		fmt.Fprintf(&sb, " %d", *fc.FetchValue)
	} else if fc.FetchExpr != nil {
		sb.WriteString(" ")
		sb.WriteString(exprSQL(fc.FetchExpr))
	}
	if fc.IsPercent {
		sb.WriteString(" ")
		sb.WriteString(f.kw("PERCENT"))
	}
	sb.WriteString(" ")
	sb.WriteString(f.kw(ast.FetchRowsKeyword(fc)))
	if fc.WithTies {
		sb.WriteString(" ")
		sb.WriteString(f.kw("WITH TIES"))
	} else {
		sb.WriteString(" ")
		sb.WriteString(f.kw("ONLY"))
	}
	return sb.String()
}

// forSQL renders a FOR UPDATE/SHARE clause.
func forSQL(lock *ast.ForClause, f *nodeFormatter) string {
	if lock.Next == nil {
		return forOneSQL(lock, f)
	}
	var sb strings.Builder
	for l := lock; l != nil; l = l.Next {
		sb.WriteString(forOneSQL(l, f))
	}
	return sb.String()
}

// forOneSQL renders one locking clause of a chain.
func forOneSQL(lock *ast.ForClause, f *nodeFormatter) string {
	var sb strings.Builder
	if lock.LockInShareMode {
		sb.WriteString(f.kw(" LOCK IN SHARE MODE"))
		if lock.NoWait {
			sb.WriteString(f.kw(" NOWAIT"))
		}
		if lock.Wait != nil {
			sb.WriteString(f.kw(" WAIT "))
			sb.WriteString(f.exprSQL(lock.Wait))
		}
		return sb.String()
	}
	sb.WriteString(f.kw(" FOR "))
	sb.WriteString(f.kw(ast.LockTypeText(lock.LockType)))
	if len(lock.Tables) > 0 {
		sb.WriteString(f.kw(" OF "))
		for i, name := range lock.Tables {
			if i > 0 {
				sb.WriteString(", ")
			}
			var q ast.NameQuote
			if i < len(lock.TableQuotes) {
				q = f.nq(lock.TableQuotes[i])
			}
			sb.WriteString(ast.QuoteQualifiedNameDots(name, q, lock.TableDots(i)))
		}
	}
	if lock.NoWait {
		sb.WriteString(f.kw(" NOWAIT"))
	}
	if lock.SkipLocked {
		sb.WriteString(f.kw(" SKIP LOCKED"))
	}
	if lock.Wait != nil {
		sb.WriteString(f.kw(" WAIT "))
		sb.WriteString(f.exprSQL(lock.Wait))
	}
	return sb.String()
}

// onConflictSQL renders an ON CONFLICT clause.
func onConflictSQL(oc *ast.OnConflict, f *nodeFormatter) string {
	var sb strings.Builder
	sb.WriteString(f.kw(" ON CONFLICT"))
	if len(oc.Target) > 0 {
		sb.WriteString(" (")
		if f.opts.KeywordCase == ast.KeywordLower {
			writeLowerConflictTargets(&sb, oc.Target, f)
		} else {
			sb.WriteString(ast.ColumnRefListSQL(oc.Target))
		}
		sb.WriteString(")")
	}
	if oc.TargetWhere != nil {
		sb.WriteString(f.kw(" WHERE "))
		sb.WriteString(f.exprSQL(oc.TargetWhere))
	}
	if oc.Constraint != "" {
		sb.WriteString(f.kw(" ON CONSTRAINT "))
		sb.WriteString(ast.QuoteColumnName(oc.Constraint))
	}
	if oc.Action.DoNothing {
		sb.WriteString(f.kw(" DO NOTHING"))
	} else if len(oc.Action.DoUpdate) > 0 {
		sb.WriteString(f.kw(" DO UPDATE SET "))
		upds := make([]string, len(oc.Action.DoUpdate))
		for i, u := range oc.Action.DoUpdate {
			upds[i] = ast.ColumnRefSQL(u.Column) + " = " + f.exprSQL(u.Value)
		}
		sb.WriteString(strings.Join(upds, ", "))
		if oc.Action.Where != nil {
			sb.WriteString(f.kw(" WHERE "))
			sb.WriteString(f.exprSQL(oc.Action.Where))
		}
	}
	return sb.String()
}

func writeLowerConflictTargets(sb *strings.Builder, targets []ast.Expression, f *nodeFormatter) {
	for i, target := range targets {
		if i != 0 {
			sb.WriteString(", ")
		}
		if term, ok := target.(*ast.ConflictIndexTerm); ok {
			sb.WriteString(f.exprSQL(term.Expr))
			sb.WriteString(f.kw(" " + term.Direction()))
		} else {
			sb.WriteString(ast.ColumnRefSQL(target))
		}
	}
}

// tableFuncSQL renders the function call of a table reference, with the Oracle
// database link of FROM pkg.f@remote_db(1) between the name and the arguments.
func (f *nodeFormatter) tableFuncSQL(t *ast.TableReference) string {
	call := f.exprSQL(t.TableFunc)
	if ast.TableRefNameSuffixSQL(t) == "" {
		return call
	}
	nameCall := &ast.FunctionCall{Name: t.TableFunc.Name, NameQuote: t.TableFunc.NameQuote}
	nameCall.SetNameDots(t.TableFunc.NameDots())
	if x := t.TableFunc.Extras; x != nil && x.BareName {
		nameCall.Extras = &ast.FunctionExtras{BareName: true}
	}
	return ast.TableFuncSQLWithLink(t, call, strings.TrimSuffix(f.exprSQL(nameCall), "()"))
}

// Protect PASSING names, types and DEFAULT expressions from keyword casing.
func (c *expressionCase) jsonClauses(x ast.JSONClauses) ast.JSONClauses {
	if len(x.Passing) > 0 {
		x.Passing = c.exprs(x.Passing)
	}
	if len(x.Tail) > 0 {
		x.Tail = c.exprs(x.Tail)
	}
	return x
}

// jsonTable cases the syntax around names and expressions. Keep the
// original table intact for the next rendering style.
func (c *expressionCase) jsonTable(t *ast.JSONTable) *ast.JSONTable {
	copy := *t
	if t.PathName != nil {
		copy.PathName = &ast.Ident{Name: c.slot(ast.QuoteNameWith(t.PathName.Name, t.PathName.Quote))}
	}
	copy.JSONClauses = c.jsonClauses(t.JSONClauses)
	copy.Columns = make([]*ast.JSONTableColumn, len(t.Columns))
	for i, col := range t.Columns {
		x := *col
		if col.Name != nil {
			x.Name = &ast.Ident{Name: c.slot(ast.QuoteColumnNameWith(col.Name.Name, col.Name.Quote))}
		}
		if col.Type != "" {
			x.Type = c.slot(lowerDataType(col.Type))
		}
		x.Path = c.expr(col.Path)
		x.Options = c.jsonClauses(col.Options)
		x.Handlers = c.jsonClauses(col.Handlers)
		if col.Nested != nil {
			x.Nested = c.jsonTable(col.Nested)
		}
		copy.Columns[i] = &x
	}
	return &copy
}
