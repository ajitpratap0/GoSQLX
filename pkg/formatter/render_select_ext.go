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

// render_select_ext.go renders the SELECT clauses that renderSelect used to
// drop or mangle: select modifiers, TOP parentheses, INTO, ARRAY JOIN,
// PREWHERE, GROUP BY modifiers, QUALIFY, START WITH / CONNECT BY, ORDER
// SIBLINGS BY, LIMIT BY, LIMIT/OFFSET expressions, FOR JSON/XML, OPTION (...)
// and FORMAT.

package formatter

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Read-only views of the optional dialect metadata. The DialectExtras
// accessors return a copy of the whole struct, which the renderers would pay
// once per field they read; these return the node's own metadata, or a
// shared zero value when it has none. Never write through the result.
var (
	zeroSelectExtras ast.SelectExtras
	zeroInsertExtras ast.InsertDialectFields
	zeroDMLExtras    ast.DMLTargetFields
)

// dmlExtras returns the optional UPDATE / DELETE dialect fields, read-only.
func dmlExtras(x *ast.DMLTargetFields) *ast.DMLTargetFields {
	if x != nil {
		return x
	}
	return &zeroDMLExtras
}

// selectExtras returns the optional SELECT dialect clauses, read-only.
func selectExtras(s *ast.SelectStatement) *ast.SelectExtras {
	if s.Extras != nil {
		return s.Extras
	}
	return &zeroSelectExtras
}

// insertExtras returns the optional INSERT dialect fields, read-only.
func insertExtras(i *ast.InsertStatement) *ast.InsertDialectFields {
	if i.Extras != nil {
		return i.Extras
	}
	return &zeroInsertExtras
}

// writeSelectPrologue writes the MySQL select modifiers and the TOP clause,
// each followed by a space.
func writeSelectPrologue(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	for _, m := range selectExtras(s).SelectModifiers {
		if t := ast.SelectModifierText(m); t != "" {
			sb.WriteString(f.kw(t))
			sb.WriteString(" ")
		}
	}
	if t := ast.SelectAsText(selectExtras(s).SelectAs); t != "" {
		sb.WriteString(f.kw(t))
		sb.WriteString(" ")
	}
	if s.Top == nil || s.Top.Count == nil {
		return
	}
	sb.WriteString(f.kw("TOP"))
	sb.WriteString(" ")
	if ast.TopNeedsParens(s.Top) {
		sb.WriteString("(")
		sb.WriteString(formatExpression(s.Top.Count, f.opts))
		sb.WriteString(")")
	} else {
		sb.WriteString(formatExpression(s.Top.Count, f.opts))
	}
	if s.Top.IsPercent {
		sb.WriteString(" ")
		sb.WriteString(f.kw("PERCENT"))
	}
	if s.Top.WithTies {
		sb.WriteString(" ")
		sb.WriteString(f.kw("WITH TIES"))
	}
	sb.WriteString(" ")
}

// selectIntoSQL renders "INTO ..." (without a leading separator).
func selectIntoSQL(in *ast.SelectInto, f *nodeFormatter) string {
	var sb strings.Builder
	if in.BulkCollect {
		sb.WriteString(f.kw("BULK COLLECT"))
		sb.WriteByte(' ')
	}
	sb.WriteString(f.kw("INTO"))
	sb.WriteString(" ")
	switch in.Kind {
	case ast.SelectIntoVariables:
		sb.WriteString(f.exprListSQL(in.Targets))
	case ast.SelectIntoOutfile, ast.SelectIntoDumpfile:
		sb.WriteString(f.kw(in.Kind))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(in.File))
		if in.Kind == ast.SelectIntoOutfile {
			if in.CharacterSet != "" {
				sb.WriteString(" ")
				sb.WriteString(f.kw("CHARACTER SET"))
				sb.WriteString(" ")
				sb.WriteString(ast.QuoteName(in.CharacterSet))
			}
			writeIntoFileOptions(&sb, in.OutfileFieldsKeyword(), in.FieldsOptions, f)
			writeIntoFileOptions(&sb, "LINES", in.LinesOptions, f)
			if in.AndStdout {
				sb.WriteString(" ")
				sb.WriteString(f.kw("AND STDOUT"))
			}
			if in.Append {
				sb.WriteString(" ")
				sb.WriteString(f.kw("APPEND"))
			}
			if in.Truncate {
				sb.WriteString(" ")
				sb.WriteString(f.kw("TRUNCATE"))
			}
			if in.Compression != nil {
				sb.WriteString(" ")
				sb.WriteString(f.kw("COMPRESSION"))
				sb.WriteString(" ")
				sb.WriteString(f.exprSQL(in.Compression))
				if in.CompressionLevel != nil {
					sb.WriteString(" ")
					sb.WriteString(f.kw("LEVEL"))
					sb.WriteString(" ")
					sb.WriteString(f.exprSQL(in.CompressionLevel))
				}
			}
		}
	default:
		if t := ast.SelectIntoTemporaryText(in.Temporary); t != "" {
			sb.WriteString(f.kw(t))
			sb.WriteString(" ")
		}
		if in.TableKeyword {
			sb.WriteString(f.kw("TABLE"))
			sb.WriteString(" ")
		}
		if in.Filegroup == nil {
			sb.WriteString(ast.QuoteQualifiedName(in.Table))
		} else {
			// A style binds its formatter, which would move f to the heap for every SELECT.
			sb.WriteString(in.SQLServerIntoTableSQL(newNodeFormatter(f.opts).ddlStyle()))
		}
	}
	return sb.String()
}

func writeIntoFileOptions(sb *strings.Builder, clause string, opts []ast.IntoFileOption, f *nodeFormatter) {
	wrote := false
	for _, o := range opts {
		kw := ast.IntoFileOptionText(o.Option)
		if kw == "" || o.Value == nil {
			continue
		}
		if !wrote {
			sb.WriteString(" ")
			sb.WriteString(f.kw(clause))
			wrote = true
		}
		sb.WriteString(" ")
		sb.WriteString(f.kw(kw))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(o.Value))
	}
}

// arrayJoinSQL renders a ClickHouse [LEFT] ARRAY JOIN clause.
func arrayJoinSQL(a *ast.ArrayJoinClause, f *nodeFormatter) string {
	var sb strings.Builder
	sb.WriteString(f.kw(a.Keyword()))
	sb.WriteString(" ")
	for i, e := range a.Elements {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(f.exprSQL(e.Expr))
		if e.Alias != "" {
			sb.WriteString(" ")
			if !e.AliasBare {
				sb.WriteString(f.kw("AS"))
				sb.WriteString(" ")
			}
			sb.WriteString(ast.QuoteNameWith(e.Alias, e.AliasQuote))
		}
	}
	return sb.String()
}

// groupBySQL renders the GROUP BY clause with its modifiers, or "" when the
// statement has none.
func groupBySQL(s *ast.SelectStatement, f *nodeFormatter) string {
	m := selectExtras(s).GroupByModifiers
	if len(s.GroupBy) == 0 && !m.All {
		if m.WithTotals {
			return f.kw("WITH TOTALS")
		}
		return ""
	}
	var sb strings.Builder
	sb.WriteString(f.kw("GROUP BY"))
	sb.WriteString(" ")
	if m.Distinct {
		sb.WriteString(f.kw("DISTINCT"))
		sb.WriteString(" ")
	}
	if m.All {
		sb.WriteString(f.kw("ALL"))
	} else {
		sb.WriteString(f.exprListSQL(s.GroupBy))
	}
	switch {
	case m.WithRollup:
		sb.WriteString(" ")
		sb.WriteString(f.kw("WITH ROLLUP"))
	case m.WithCube:
		sb.WriteString(" ")
		sb.WriteString(f.kw("WITH CUBE"))
	}
	if m.WithTotals {
		sb.WriteString(" ")
		sb.WriteString(f.kw("WITH TOTALS"))
	}
	return sb.String()
}

// writeHierarchical writes the START WITH and CONNECT BY clauses, each
// preceded by a clause separator.
func writeHierarchical(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	startAfter := s.ConnectBy != nil && s.ConnectBy.StartWithAfter
	writeStart := func() {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("START WITH"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(s.StartWith, f.opts))
	}
	if s.StartWith != nil && !startAfter {
		writeStart()
	}
	if s.ConnectBy != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("CONNECT BY"))
		sb.WriteString(" ")
		if s.ConnectBy.NoCycle {
			sb.WriteString(f.kw("NOCYCLE"))
			sb.WriteString(" ")
		}
		sb.WriteString(formatExpression(s.ConnectBy.Condition, f.opts))
	}
	if s.StartWith != nil && startAfter {
		writeStart()
	}
}

// writeQualifyModel writes QUALIFY and the Oracle MODEL clause.
func writeQualifyModel(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	if s.Qualify != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("QUALIFY"))
		sb.WriteString(" ")
		sb.WriteString(formatExpression(s.Qualify, f.opts))
	}
	if s.Extras != nil && s.Extras.Model != nil && s.Extras.Model.Text != "" {
		// The Oracle MODEL clause is kept as written (see ast.ModelClause).
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("MODEL"))
		sb.WriteString(" ")
		sb.WriteString(s.Extras.Model.Text)
	}
}

// writeOffsetClause writes the OFFSET clause, preceded by a clause separator.
// It keeps ROWS when it was written or a FETCH clause follows.
func writeOffsetClause(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	sb.WriteString(f.clauseSep())
	sb.WriteString(f.kw("OFFSET"))
	sb.WriteString(" ")
	sb.WriteString(offsetValueSQL(s, f))
	if selectExtras(s).OffsetRows || s.Fetch != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw(ast.OffsetRowsKeyword(s)))
	}
}

// offsetValueSQL renders the OFFSET value: Offset, else OffsetExpr.
func offsetValueSQL(s *ast.SelectStatement, f *nodeFormatter) string {
	if s.Offset != nil {
		return strconv.Itoa(*s.Offset)
	}
	return f.exprSQL(selectExtras(s).OffsetExpr)
}

// writeLimitOffsetClauses writes LIMIT BY, LIMIT and OFFSET, each preceded by
// a clause separator. OFFSET keeps ROWS when it was written or a FETCH
// clause follows.
func writeLimitOffsetClauses(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	if lb := selectExtras(s).LimitBy; lb != nil && lb.Count != nil && len(lb.Exprs) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("LIMIT"))
		sb.WriteString(" ")
		if lb.Comma && lb.Offset != nil {
			sb.WriteString(f.exprSQL(lb.Offset))
			sb.WriteString(", ")
		}
		sb.WriteString(f.exprSQL(lb.Count))
		if lb.Offset != nil && !lb.Comma {
			sb.WriteString(" ")
			sb.WriteString(f.kw("OFFSET"))
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(lb.Offset))
		}
		sb.WriteString(" ")
		sb.WriteString(f.kw("BY"))
		sb.WriteString(" ")
		sb.WriteString(f.exprListSQL(lb.Exprs))
	}
	// The order written wins: MySQL LIMIT offset, count (LimitComma) and
	// PostgreSQL OFFSET m LIMIT n (OffsetFirst) are kept as written. Without
	// either, two bind parameters written offset first are kept in that
	// order for the dialects with LIMIT offset, count (limitCommaOperands),
	// since parameters are bound in text order.
	both := s.HasLimit() && s.HasOffset()
	comma := selectExtras(s).LimitComma && both
	offsetFirst := selectExtras(s).OffsetFirst && both && !comma
	if !comma && !offsetFirst {
		_, _, comma = limitCommaOperands(s, f.opts.Dialect)
	}
	if offsetFirst {
		// PostgreSQL OFFSET m LIMIT n, in the order written.
		writeOffsetClause(sb, s, f)
	}
	if s.HasLimit() {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("LIMIT"))
		sb.WriteString(" ")
		if comma {
			// MySQL LIMIT offset, count, as written.
			sb.WriteString(offsetValueSQL(s, f))
			sb.WriteString(", ")
		}
		switch {
		case s.Limit != nil:
			sb.WriteString(strconv.Itoa(*s.Limit))
		case selectExtras(s).LimitExpr != nil:
			sb.WriteString(f.exprSQL(selectExtras(s).LimitExpr))
		default:
			sb.WriteString(f.kw("ALL"))
		}
		if duck := duckDBSelect(s); duck.PercentSign {
			sb.WriteString("%")
		} else if duck.LimitPercent {
			sb.WriteString(" ")
			sb.WriteString(f.kw("PERCENT"))
		}
		if selectExtras(s).LimitWithTies {
			sb.WriteString(" ")
			sb.WriteString(f.kw("WITH TIES"))
		}
	}
	if s.HasOffset() && !comma && !offsetFirst {
		writeOffsetClause(sb, s, f)
	}
	if x := mysqlSelect(s); x.RowsExamined != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("ROWS EXAMINED"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(x.RowsExamined))
	}
	if x := mysqlSelect(s); x.Procedure != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("PROCEDURE"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(x.Procedure))
	}
}

// limitCommaOperands returns the OFFSET and LIMIT values of a statement that
// must be written LIMIT offset, count: both are placeholders, the offset
// came first in the source (MySQL, MariaDB and SQLite LIMIT ?, ?), and the
// dialect accepts the comma form or, like generic, keeps parameters as
// written. Placeholders bind in text order, so writing
// LIMIT count OFFSET offset would bind them the other way round.
func limitCommaOperands(s *ast.SelectStatement, dialect string) (offset, count ast.Expression, ok bool) {
	switch dialect {
	case "mysql", "mariadb", "sqlite", "generic":
	default:
		return nil, nil, false
	}
	x := s.Extras
	if x == nil || s.Limit != nil || s.Offset != nil || x.LimitWithTies || x.OffsetRows || s.Fetch != nil {
		return nil, nil, false
	}
	o, ok1 := x.OffsetExpr.(*ast.LiteralValue)
	c, ok2 := x.LimitExpr.(*ast.LiteralValue)
	if !ok1 || !ok2 || o == nil || c == nil || o.Type != "placeholder" || c.Type != "placeholder" {
		return nil, nil, false
	}
	op, cp := o.SourcePos(), c.SourcePos()
	if op.Line == 0 || cp.Line == 0 || cp.Line < op.Line || (cp.Line == op.Line && cp.Column <= op.Column) {
		return nil, nil, false
	}
	return o, c, true
}

// forOutputSQL renders " FOR JSON|XML|BROWSE ..." (with a leading space), or
// "" for an unknown kind.
func forOutputSQL(fo *ast.ForOutputClause, f *nodeFormatter) string {
	kind := ast.ForOutputKindText(fo.Kind)
	if kind == "" {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(" ")
	sb.WriteString(f.kw("FOR"))
	sb.WriteString(" ")
	sb.WriteString(f.kw(kind))
	if mode := ast.ForOutputModeText(fo.Mode); mode != "" {
		sb.WriteString(" ")
		sb.WriteString(f.kw(mode))
		if fo.ModeArg != nil {
			sb.WriteString("(")
			sb.WriteString(f.exprSQL(fo.ModeArg))
			sb.WriteString(")")
		}
	}
	for _, o := range fo.Options {
		name := ast.ForOutputOptionText(o.Name)
		if name == "" {
			continue
		}
		sb.WriteString(", ")
		sb.WriteString(f.kw(name))
		if o.Arg != nil {
			sb.WriteString("(")
			sb.WriteString(f.exprSQL(o.Arg))
			sb.WriteString(")")
		}
	}
	return sb.String()
}

// queryHintsSQL renders "OPTION (hint, ...)" (without a leading separator).
func queryHintsSQL(hints []ast.QueryHint, f *nodeFormatter) string {
	var sb strings.Builder
	sb.WriteString(f.kw("OPTION"))
	sb.WriteString(" (")
	first := true
	for i := range hints {
		h := &hints[i]
		name := ast.QueryHintNameText(h.Name)
		if name == "" {
			continue
		}
		if !first {
			sb.WriteString(", ")
		}
		first = false
		sb.WriteString(f.kw(name))
		if h.Value != nil {
			if h.Equals {
				sb.WriteString(" = ")
			} else {
				sb.WriteString(" ")
			}
			sb.WriteString(f.exprSQL(h.Value))
		}
		if h.HasArgs {
			sb.WriteString(" (")
			for j, a := range h.Args {
				if j > 0 {
					sb.WriteString(", ")
				}
				sb.WriteString(f.exprSQL(a.Expr))
				if a.Unknown {
					sb.WriteString(" ")
					sb.WriteString(f.kw("UNKNOWN"))
				}
			}
			sb.WriteString(")")
		}
	}
	sb.WriteString(")")
	return sb.String()
}

// writeSelectEpilogue writes the clauses after FOR UPDATE: FOR JSON/XML,
// SETTINGS, OPTION (...) and FORMAT.
func writeSelectEpilogue(sb *strings.Builder, s *ast.SelectStatement, f *nodeFormatter) {
	x := selectExtras(s)
	if x.ForOutput != nil {
		sb.WriteString(forOutputSQL(x.ForOutput, f))
	}
	if s.Privacy == ast.NoPrivacyMode && len(s.Settings) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("SETTINGS"))
		sb.WriteString(" ")
		parts := make([]string, len(s.Settings))
		for i := range s.Settings {
			parts[i] = s.Settings[i].SQL()
		}
		sb.WriteString(strings.Join(parts, ", "))
	}
	if len(x.QueryHints) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(queryHintsSQL(x.QueryHints, f))
	}
	if n := ast.FormatNameText(x.OutputFormat); n != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("FORMAT"))
		sb.WriteString(" ")
		sb.WriteString(n)
	}
}

// joinKeywordsSQL renders the keywords of a join ("LEFT JOIN", "CROSS
// APPLY", "GLOBAL ANY LEFT JOIN", ...) with the formatter's keyword case.
func joinKeywordsSQL(j *ast.JoinClause, f *nodeFormatter) string {
	return f.kw(ast.JoinKeywordsText(j))
}

// interpolateSQL renders " INTERPOLATE [(col [AS expr], ...)]".
func interpolateSQL(c *ast.InterpolateClause, f *nodeFormatter) string {
	var sb strings.Builder
	sb.WriteString(" ")
	sb.WriteString(f.kw("INTERPOLATE"))
	if len(c.Items) == 0 {
		return sb.String()
	}
	sb.WriteString(" (")
	for i, it := range c.Items {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(ast.QuoteName(it.Column))
		if it.Expr != nil {
			sb.WriteString(" ")
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(it.Expr))
		}
	}
	sb.WriteString(")")
	return sb.String()
}

// normalizeLimitForDialect rewrites LIMIT / OFFSET (integer or expression
// values) into TOP or OFFSET ... FETCH for SQL Server and into FETCH FIRST
// for Oracle, on the caller's shallow copy of the statement. LIMIT ALL means
// no limit and is dropped for those dialects.
func normalizeLimitForDialect(s *ast.SelectStatement, dialect string) {
	if dialect != "sqlserver" && dialect != "oracle" {
		return
	}
	if s.Extras != nil {
		// renderSelect copied the statement; detach metadata before normalization.
		x := *s.Extras
		s.Extras = &x
		s.Extras.LimitAll = false
	}
	if s.Limit == nil && selectExtras(s).LimitExpr == nil {
		return
	}
	newFetch := func(fetchType string) *ast.FetchClause {
		fc := &ast.FetchClause{FetchType: fetchType}
		if s.Limit != nil {
			v := int64(*s.Limit)
			fc.FetchValue = &v
		} else {
			fc.FetchExpr = selectExtras(s).LimitExpr
		}
		return fc
	}
	clearLimit := func() {
		s.Limit = nil
		if s.Extras != nil {
			s.Extras.LimitExpr, s.Extras.LimitWithTies = nil, false
		}
	}
	// moveOffset moves an integer OFFSET into the FETCH clause; an OFFSET
	// expression stays on the statement and renders as OFFSET expr ROWS.
	moveOffset := func(fc *ast.FetchClause, defaultZero bool) {
		switch {
		case s.Offset != nil:
			v := int64(*s.Offset)
			fc.OffsetValue = &v
			s.Offset = nil
		case selectExtras(s).OffsetExpr == nil && defaultZero:
			var zero int64
			fc.OffsetValue = &zero
		}
	}

	switch dialect {
	case "sqlserver":
		if s.Top != nil {
			return
		}
		if s.HasOffset() || len(s.OrderBy) > 0 {
			// SQL Server 2012+ OFFSET/FETCH syntax (requires ORDER BY in practice,
			// but we emit it faithfully and let the database validate).
			s.Fetch = newFetch("NEXT")
			moveOffset(s.Fetch, true)
		} else {
			// Simple TOP N
			var count ast.Expression = selectExtras(s).LimitExpr
			if s.Limit != nil {
				count = &ast.LiteralValue{Value: *s.Limit, Type: "int"}
			}
			s.Top = &ast.TopClause{Count: count}
		}
		clearLimit()

	case "oracle":
		if s.Fetch != nil {
			return
		}
		s.Fetch = newFetch("FIRST")
		moveOffset(s.Fetch, false)
		clearLimit()
	}
}

// tableSubqueryForDialect uses the same renderer as a top-level statement so
// derived tables and JOIN operands receive target-dialect row-limit syntax.
func tableSubqueryForDialect(s ast.Statement, f *nodeFormatter) string {
	if f.opts.Dialect == "" {
		return f.tableSubquerySQL(s)
	}
	return dialectSubquerySQL(s, f.opts)
}

// dialectSubquerySQL takes options by value so callers' closures need not
// capture (and heap-allocate) the node formatter.
func dialectSubquerySQL(s ast.Statement, parent ast.FormatOptions) string {
	opts := nestedOpts(parent)
	opts.NewlinePerClause = false
	return formatStatement(s, opts)
}

// selectColumnsForDialect preserves expression SQL's parentheses and aliases
// while routing embedded scalar queries through target-dialect rendering.
// Only expressions containing a query need copying; the caller's AST stays intact.
func selectColumnsForDialect(columns []ast.Expression, f *nodeFormatter) string {
	plain := f.exprListSQL(columns)
	// A scalar subquery always renders a SELECT keyword; without one the
	// plain rendering is already correct and costs nothing extra.
	if f.opts.Dialect == "" || !containsFoldASCII(plain, "select") {
		return plain
	}
	hasQuery := false
	visit := func(n ast.Node) bool {
		if _, ok := n.(*ast.SubqueryExpression); ok {
			hasQuery = true
		}
		return !hasQuery
	}
	queries := make([]bool, len(columns))
	for i, column := range columns {
		hasQuery = false
		ast.Inspect(column, visit)
		queries[i] = hasQuery
	}
	rendered := make([]string, len(columns))
	for i, column := range columns {
		if !queries[i] {
			rendered[i] = f.exprSQL(column)
			continue
		}
		value := copyRenderValue(reflect.ValueOf(column), make(map[uintptr]reflect.Value))
		copy, ok := value.Interface().(ast.Expression)
		if !ok {
			rendered[i] = f.exprSQL(column)
			continue
		}
		opts := f.opts
		ast.Inspect(copy, func(n ast.Node) bool {
			query, ok := n.(*ast.SubqueryExpression)
			if !ok {
				return true
			}
			query.Subquery = &ast.UtilityStatement{Text: dialectSubquerySQL(query.Subquery, opts)}
			return false
		})
		rendered[i] = f.exprSQL(copy)
	}
	return strings.Join(rendered, ", ")
}

// containsFoldASCII reports whether s contains the lower-case ASCII word sub,
// ignoring ASCII case, without allocating.
func containsFoldASCII(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		j := 0
		for ; j < len(sub); j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				break
			}
		}
		if j == len(sub) {
			return true
		}
	}
	return false
}

func writeInterleavedJoins(sb *strings.Builder, joins []ast.JoinClause, arrays []ast.ArrayJoinPlacement, f *nodeFormatter) {
	next := 0
	for i := 0; i <= len(joins); i++ {
		for next < len(arrays) && arrays[next].After == i {
			sb.WriteString(f.clauseSep())
			sb.WriteString(arrayJoinSQL(arrays[next].Clause, f))
			next++
		}
		if i < len(joins) {
			if !joins[i].Comma {
				sb.WriteString(f.clauseSep())
			}
			sb.WriteString(joinSQL(&joins[i], f))
		}
	}
}
