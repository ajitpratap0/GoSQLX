// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Check only the source dialect's own spellings, once for the whole script.
// Sequence calls reuse the existing word mask. The other forms need no bits.
type rowFormScreen struct {
	generators, sequences, limitBy, prewhere, outerJoins, rownum bool
}

func screenRowForms(sql string, words wordSet, from, to keywords.SQLDialect, prefilter bool) rowFormScreen {
	var r rowFormScreen
	if from == to {
		return r
	}
	switch from {
	case dPostgres, dSnowflake:
		r.generators = !prefilter || strings.IndexByte(sql, '(') >= 0 && (containsFold(sql, "generat") ||
			from == dSnowflake && (containsFold(sql, "seq4") || containsFold(sql, "seq8")))
		r.sequences = words.has(wordNextSet | wordCurrval)
	case dOracle:
		r.outerJoins = !prefilter || hasOuterMarker(sql)
		r.rownum = !prefilter || containsFold(sql, "rownum")
		r.sequences = words.has(wordNextSet | wordCurrval)
	case dSQLServer, dMariaDB:
		r.sequences = !prefilter || from == dMariaDB && words.has(wordNextSet) ||
			(containsFold(sql, "next") || from == dMariaDB && containsFold(sql, "previous")) && containsFold(sql, "value")
	case dClickHouse:
		r.generators = !prefilter || containsFold(sql, "numbers")
		r.limitBy = !prefilter || hasLimitBy(sql)
		r.prewhere = !prefilter || containsFold(sql, "prewhere")
	}
	return r
}

func (r rowFormScreen) rewrite(stmt ast.Statement, sql string, from, to keywords.SQLDialect, index int, refused *refusals) {
	if r.outerJoins {
		translateOracleJoins(stmt, to, index, refused)
	}
	if r.sequences {
		translateSequences(stmt, sql, from, to, index, refused)
	}
	if r.generators {
		translateRowSources(stmt, from, to, index, refused)
	}
	if r.limitBy {
		translateLimitBy(stmt, to, index, refused)
	}
}

func builtin(e ast.Expression, name string) bool {
	f, ok := e.(*ast.FunctionCall)
	return ok && f != nil && f.NameQuote == 0 && strings.EqualFold(f.Name, name)
}

func translateRowSources(stmt ast.Statement, from, to keywords.SQLDialect, index int, refused *refusals) {
	ast.Inspect(stmt, func(node ast.Node) bool {
		switch s := node.(type) {
		case *ast.SelectStatement:
			rewrite := func(r *ast.TableReference) {
				construct, hint := rewriteGenerator(s, r, from, to)
				if hint != "" {
					// Direct SEQ calls are reported separately at each call site.
					if construct == "SEQ4()" || construct == "SEQ8()" {
						*r = ast.TableReference{Name: "generated", Alias: r.Alias}
						return
					}
					refused.add(index, &UnsupportedConstructError{Construct: construct, Target: to, Pos: s.Pos, Hint: hint})
				}
			}
			for i := range s.Joins {
				rewrite(&s.Joins[i].Right)
			}
			for i := range s.From {
				rewrite(&s.From[i])
			}
			if len(s.Joins) > 0 && len(s.From) > 0 && s.Joins[0].Left.TableFunc != nil {
				s.Joins[0].Left = s.From[0]
			}
		case *ast.TableReference:
			return s.TableFunc == nil
		case *ast.FunctionCall:
			if from == dSnowflake && (builtin(s, "SEQ4") || builtin(s, "SEQ8")) {
				refused.add(index, &UnsupportedConstructError{Construct: strings.ToUpper(s.Name) + "()", Pos: s.Pos, Target: to, Hint: "use ROW_NUMBER for gapless numbering"})
			}
			if from == dPostgres && builtin(s, "generate_series") {
				refused.add(index, &UnsupportedConstructError{Construct: "GENERATE_SERIES() outside FROM", Target: to, Pos: s.Pos, Hint: "move generate_series into FROM"})
			}
		}
		return true
	})
}

type integerSeries struct {
	start, stop, step, count int64
}

func signedBound(e ast.Expression) (int64, bool) {
	if u, ok := e.(*ast.UnaryExpression); ok {
		n, valid := decimalInt(u.Expr)
		if u.Operator == ast.Minus {
			return -n, valid
		}
		return n, valid && u.Operator == ast.Plus
	}
	return decimalInt(e)
}

// PostgreSQL includes the stop value only when the step reaches it.
// https://www.postgresql.org/docs/current/functions-srf.html
func seriesBounds(args []ast.Expression) (integerSeries, bool) {
	var g integerSeries
	if len(args) != 2 && len(args) != 3 {
		return g, false
	}
	a, ok := signedBound(args[0])
	b, valid := signedBound(args[1])
	step := int64(1)
	if len(args) == 3 {
		var good bool
		step, good = signedBound(args[2])
		ok = ok && good
	}
	if !ok || !valid || step == 0 {
		return g, false
	}
	g = integerSeries{start: a, stop: b, step: step}
	if step > 0 && a > b || step < 0 && a < b {
		return g, true
	}
	// Unsigned subtraction also handles ranges spanning zero.
	distance, stride := uint64(b)-uint64(a), uint64(step)
	if step < 0 {
		distance, stride = -distance, -stride
	}
	if distance/stride >= math.MaxInt64 {
		return g, false
	}
	g.count = int64(distance/stride) + 1
	return g, true
}

func rewriteGenerator(s *ast.SelectStatement, r *ast.TableReference, from, to keywords.SQLDialect) (string, string) {
	f := r.TableFunc
	var g integerSeries
	var construct, col string
	var quote ast.NameQuote
	switch {
	case from == dPostgres && builtin(f, "generate_series"):
		construct = "GENERATE_SERIES() in FROM"
		col, quote = r.Alias, r.AliasQuote
		if col == "" {
			col = "generate_series"
		}
		if a := r.ColumnAliases; a != nil {
			if len(a.Names) != 1 || len(a.Types) != 0 {
				return construct, "use a single integer column"
			}
			col, quote = a.Names[0], quoteAt(a.Quotes, 0)
		}
		var ok bool
		g, ok = seriesBounds(f.Arguments)
		if !ok && to == dSQLServer && applySeries(s, r, col, quote) {
			return "", ""
		}
		if !ok {
			return construct, "use integer literal bounds and a nonzero integer step"
		}
	case from == dClickHouse && strings.EqualFold(r.Name, "system.numbers"):
		return "system.numbers", "use numbers with an explicit row count"
	case from == dClickHouse && builtin(f, "numbers"):
		// ClickHouse numbers takes a count, and its column is UInt64.
		// https://clickhouse.com/docs/sql-reference/table-functions/numbers
		construct, col = "numbers()", "number"
		args := f.Arguments
		if len(args) != 1 && len(args) != 2 {
			return construct, "use numbers(count) or numbers(start, count)"
		}
		start, valid := int64(0), true
		if len(args) == 2 {
			start, valid = decimalInt(args[0])
		}
		count, ok := decimalInt(args[len(args)-1])
		if !ok || !valid || count > 0 && count-1 > math.MaxInt64-start {
			return construct, "use nonnegative integer literals in the signed integer range"
		}
		g = integerSeries{start, start + count - 1, 1, count}
		if to == dOracle {
			// NUMBER is reserved in Oracle. The generated column has known case.
			// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Oracle-SQL-Reserved-Words.html
			quote = ast.QuotedName('"')
			ast.Inspect(s, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectStatement:
					return x == s
				case *ast.Identifier:
					if x.Name == col && (x.Table == "" || x.Table == r.Alias || r.Alias == "" && x.Table == r.Name) {
						x.Quotes = x.Quotes.WithStyle('"').WithPart(0)
					}
				}
				return true
			})
		}
	case from == dSnowflake && builtin(f, "TABLE") && len(f.Arguments) == 1 && builtin(f.Arguments[0], "GENERATOR"):
		construct, col = "TABLE(GENERATOR())", "n"
		args := f.Arguments[0].(*ast.FunctionCall).Arguments
		if len(args) != 1 {
			return construct, "specify ROWCOUNT alone"
		}
		a, ok := args[0].(*ast.NamedArgument)
		if !ok || !strings.EqualFold(a.Name, "ROWCOUNT") {
			return construct, "specify ROWCOUNT alone"
		}
		count, ok := decimalInt(a.Value)
		if !ok {
			return construct, "use an integer literal for ROWCOUNT"
		}
		if why := generatorProjection(s); why != "" {
			return why, "select only ROW_NUMBER() over the generated rows"
		}
		g = integerSeries{1, count, 1, count}
	default:
		return "", ""
	}
	if r.WithOrdinality || r.Lateral || r.Pivot != nil || r.Unpivot != nil {
		return construct, "use a plain row generator"
	}
	alias := r.Alias
	if alias == "" {
		alias = r.Name
	}
	if from == dSnowflake && r.Alias == "" {
		alias = "generated"
	}
	out := ast.TableReference{Alias: alias, AliasQuote: r.AliasQuote}
	if hint := g.render(&out, col, quote, to); hint != "" {
		return construct, hint
	}
	*r = out
	return "", ""
}

// SQL Server evaluates a correlated table function on the right of APPLY.
// ClickHouse numbers needs constant arguments, so it cannot read a left row.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/from-transact-sql
// https://clickhouse.com/docs/sql-reference/table-functions/numbers
func applySeries(s *ast.SelectStatement, r *ast.TableReference, col string, quote ast.NameQuote) bool {
	args := r.TableFunc.Arguments
	if len(args) < 2 || len(args) > 3 || r.WithOrdinality {
		return false
	}
	column := false
	for _, arg := range args[:2] {
		if _, ok := arg.(*ast.Identifier); ok {
			column = true
		} else if _, ok := signedBound(arg); !ok {
			return false
		}
	}
	if !column {
		return false
	}
	if len(args) == 2 {
		args = append(args, rowInt(1))
	} else if step, ok := signedBound(args[2]); !ok || step == 0 {
		return false
	}
	alias := r.Alias
	if alias == "" {
		alias = "generate_series"
	}
	out := ast.TableReference{Name: "GENERATE_SERIES", TableFunc: call("GENERATE_SERIES", args...), Alias: alias, AliasQuote: r.AliasQuote, ColumnAliases: &ast.ColumnAliasList{Names: []string{col}, Quotes: []ast.NameQuote{quote}}}
	if len(s.From) == 2 && r == &s.From[1] && len(s.Joins) == 0 {
		s.From = s.From[:1]
		s.Joins = []ast.JoinClause{{Type: "CROSS APPLY", Left: s.From[0], Right: out}}
		return true
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		if &j.Right == r && j.Type == "CROSS" {
			j.Type, j.Right = "CROSS APPLY", out
			return true
		}
	}
	return false
}

// SEQ4 and SEQ8 can have gaps. Sorting by one still produces a dense
// ROW_NUMBER when there is just one partition and no other projection.
// https://docs.snowflake.com/en/sql-reference/functions/generator
// https://docs.snowflake.com/en/sql-reference/functions/seq1
// https://docs.snowflake.com/en/sql-reference/functions/row_number
func generatorProjection(s *ast.SelectStatement) string {
	const bad = "TABLE(GENERATOR())"
	if len(s.From) != 1 || len(s.Joins) != 0 || s.Where != nil || len(s.GroupBy) > 0 || s.Having != nil || s.Qualify != nil || len(s.OrderBy) > 0 || s.Limit != nil || s.Offset != nil || len(s.Columns) == 0 {
		return bad
	}
	for _, c := range s.Columns {
		e, _, _ := unalias(c)
		if builtin(e, "SEQ4") || builtin(e, "SEQ8") {
			return strings.ToUpper(e.(*ast.FunctionCall).Name) + "()"
		}
		if !builtin(e, "ROW_NUMBER") {
			return bad
		}
		f := e.(*ast.FunctionCall)
		if len(f.Arguments) != 0 {
			return bad
		}
		if w := f.Over; w != nil {
			if len(w.PartitionBy) > 0 || w.Name != "" || w.BaseWindow != "" || len(w.OrderBy) > 1 || w.FrameClause != nil {
				return bad
			}
			if len(w.OrderBy) == 1 {
				k := w.OrderBy[0].Expression
				if _, constant := k.(*ast.LiteralValue); !constant && !builtin(k, "SEQ4") && !builtin(k, "SEQ8") {
					return bad
				}
			}
		}
	}
	if len(s.Columns) != 1 {
		return bad
	}
	id := &ast.Identifier{Name: "n"}
	if a, ok := s.Columns[0].(*ast.AliasedExpression); ok {
		a.Expr = id
	} else {
		s.Columns[0] = id
	}
	return ""
}

func rowInt(n int64) ast.Expression { return intLiteral(strconv.FormatInt(n, 10)) }
func rowBinary(left ast.Expression, op string, right ast.Expression) ast.Expression {
	return &ast.BinaryExpression{Left: left, Operator: op, Right: right}
}

func (g integerSeries) render(r *ast.TableReference, col string, quote ast.NameQuote, to keywords.SQLDialect) string {
	a, b, step := g.start, g.stop, g.step
	s := &ast.SelectStatement{}
	r.Subquery = s
	var value ast.Expression
	switch to {
	case dPostgres, dSQLServer:
		// SQL Server 2022 needs compatibility level 160. Its default step can
		// be negative, so always supply the step. Rename value at the source.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/generate-series-transact-sql
		// https://www.postgresql.org/docs/current/queries-table-expressions.html
		name := "generate_series"
		args := []ast.Expression{rowInt(a), rowInt(b), rowInt(step)}
		if to == dSQLServer {
			name = "GENERATE_SERIES"
			if a < math.MinInt32 || a > math.MaxInt32 || b < math.MinInt32 || b > math.MaxInt32 || step < math.MinInt32 || step > math.MaxInt32 {
				for i, e := range args {
					args[i] = &ast.CastExpression{Expr: e, Type: "BIGINT"}
				}
			}
		}
		r.Subquery = nil
		r.Name, r.TableFunc = name, call(name, args...)
		r.ColumnAliases = &ast.ColumnAliasList{Names: []string{col}, Quotes: []ast.NameQuote{quote}}
		return ""
	case dClickHouse:
		// numbers produces consecutive unsigned integers starting at the offset.
		// https://clickhouse.com/docs/sql-reference/table-functions/numbers
		start := a
		value = &ast.Identifier{Name: "number"}
		if step != 1 || a < 0 {
			start = 0
			value = rowBinary(rowInt(a), "+", rowBinary(call("toInt128", value), "*", rowInt(step)))
		}
		s.From = []ast.TableReference{{Name: "numbers", TableFunc: call("numbers", rowInt(start), rowInt(g.count))}}
	case dMariaDB:
		// Sequence tables avoid max_recursive_iterations. A descending name
		// reverses the ascending series, so use the last reachable endpoint.
		// https://mariadb.com/docs/server/server-usage/storage-engines/sequence-storage-engine
		// https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/selecting-data/common-table-expressions/recursive-common-table-expressions-overview
		if g.count == 0 {
			value = rowInt(a)
			s.Where = rowBinary(rowInt(1), "=", rowInt(0))
			break
		}
		last := a + (g.count-1)*step
		if a < 0 || last < 0 {
			s.From = []ast.TableReference{{Name: fmt.Sprintf("seq_0_to_%d_step_1", g.count-1)}}
			value = rowBinary(rowInt(a), "+", rowBinary(&ast.CastExpression{Expr: &ast.Identifier{Name: "seq"}, Type: "SIGNED"}, "*", rowInt(step)))
			break
		}
		if step < 0 {
			step = -step
		}
		s.From = []ast.TableReference{{Name: fmt.Sprintf("seq_%d_to_%d_step_%d", a, last, step)}}
		value = &ast.Identifier{Name: "seq"}
	case dOracle:
		// CONNECT BY emits a root even for a zero count.
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Hierarchical-Queries.html
		level := func() ast.Expression { return &ast.LiteralValue{Type: "keyword", Value: "LEVEL"} }
		value = rowBinary(rowInt(a), "+", rowBinary(paren(rowBinary(level(), "-", rowInt(1))), "*", rowInt(step)))
		s.From = []ast.TableReference{{Name: "dual"}}
		s.ConnectBy = &ast.ConnectByClause{Condition: rowBinary(level(), "<=", rowInt(g.count))}
		if g.count == 0 {
			s.Where = rowBinary(rowInt(1), "=", rowInt(0))
		}
	case dMySQL, dSQLite, dSnowflake:
		// MySQL defaults to 1000 recursive levels. Guard the seed as well.
		// https://dev.mysql.com/doc/refman/8.4/en/with.html
		// https://www.sqlite.org/lang_with.html
		// https://docs.snowflake.com/en/sql-reference/constructs/with
		if to == dMySQL && g.count > 1000 {
			return "reduce the range to at most 1000 rows for cte_max_recursion_depth"
		}
		if g.count > 0 && (step > 0 && b > math.MaxInt64-step || step < 0 && b < math.MinInt64-step) {
			return "keep the final recursive addition within the signed integer range"
		}
		seed := &ast.SelectStatement{Columns: []ast.Expression{rowInt(a)}}
		if g.count == 0 {
			seed.Where = rowBinary(rowInt(1), "=", rowInt(0))
		}
		op, cmp := "+", "<="
		if step < 0 {
			op, cmp, step = "-", ">=", -step
		}
		next := func() ast.Expression { return rowBinary(&ast.Identifier{Name: "n"}, op, rowInt(step)) }
		recur := &ast.SelectStatement{Columns: []ast.Expression{next()}, From: []ast.TableReference{{Name: "s"}}, Where: rowBinary(next(), cmp, rowInt(b))}
		cte := &ast.CommonTableExpr{Name: "s", Columns: []string{"n"}, Statement: &ast.SetOperation{Left: seed, Operator: "UNION", All: true, Right: recur}}
		s.With = &ast.WithClause{Recursive: true, CTEs: []*ast.CommonTableExpr{cte}}
		s.From = []ast.TableReference{{Name: "s"}}
		value = &ast.Identifier{Name: "n"}
	default:
		return "generate the integer rows in a separate table"
	}
	if id, ok := value.(*ast.Identifier); !ok || id.Name != col || quote != 0 {
		value = &ast.AliasedExpression{Expr: value, Alias: col, AliasQuote: quote}
	}
	s.Columns = []ast.Expression{value}
	return ""
}

// PREWHERE reads the columns needed for its predicate first. Rows must
// satisfy both predicates regardless of the order in which they are read.
// https://clickhouse.com/docs/sql-reference/statements/select/prewhere
func translatePrewhere(stmt ast.Statement) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectStatement); ok && s.PrewhereClause != nil {
			p := s.PrewhereClause
			if s.Where != nil {
				p = rowBinary(andOperand(p), "AND", andOperand(s.Where))
			}
			s.Where, s.PrewhereClause = p, nil
		}
		return true
	})
}

func andOperand(e ast.Expression) ast.Expression {
	if b, ok := e.(*ast.BinaryExpression); ok && strings.EqualFold(b.Operator, "OR") {
		return paren(e)
	}
	return e
}
