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

package transpiler

import (
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Rewrites into the form the target engine reads, where it has an exact one
// (#1149). They run before the target checks, which then see the new nodes.
// What has no exact form is refused in target_gaps.go.

// adapt rewrites stmt for the target.
func (w *hazardWalk) adapt(stmt ast.Statement, gaps gapScreen) {
	if w.groupingOnly || w.to == dSnowflake {
		return
	}
	// Replacing an expression cannot fail here: refusals go to w.late.
	if gaps.expressions {
		_ = rules.RewriteExpressions(stmt, w.adaptExpr)
	}
	if gaps.clauses {
		w.adaptClauses(stmt)
	}
	w.adaptStatement(stmt)
	w.adaptForms(stmt)
	if gaps.names {
		w.quoteTargetWords(stmt)
	}
}

// adaptClauses rewrites the clauses of every statement and query in stmt.
func (w *hazardWalk) adaptClauses(stmt ast.Statement) {
	forms := w.from != w.to && w.to != dGeneric
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.SelectStatement:
			w.inlineWindows(s)
			w.adaptConditions(s)
		case *ast.CommonTableExpr:
			w.dropMaterialized(s)
		case *ast.UpdateStatement:
			w.condition(&s.Where)
			if s.Where == nil && w.to == dClickHouse {
				// ClickHouse requires WHERE on UPDATE and DELETE.
				s.Where = trueLiteral()
			}
		case *ast.DeleteStatement:
			w.condition(&s.Where)
			if s.Where == nil && w.to == dClickHouse {
				s.Where = trueLiteral()
			}
		case *ast.MergeStatement:
			w.condition(&s.OnCondition)
			for _, c := range s.WhenClauses {
				if c != nil {
					w.condition(&c.Condition)
				}
			}
		}
		if forms {
			w.adaptForm(n)
		}
		return true
	})
}

// gapScreen tells which rewrites of adapt a source text can need. Each field
// is a superset test: true only costs a walk.
type gapScreen struct{ expressions, clauses, names bool }

func findGaps(sql string, src sourceFeatures, from, to keywords.SQLDialect, prefilter bool) gapScreen {
	if !prefilter {
		return gapScreen{true, true, true}
	}
	if from == to {
		return gapScreen{}
	}
	words := findWords(sql)
	windows := to == dSQLServer || to == dOracle
	return gapScreen{
		// adaptExpr: function names, IS DISTINCT FROM however the source
		// spells it (<=>, IS in SQLite, DECODE, EQUAL_NULL), -> and ->>.
		expressions: windows || from == dSQLite || strings.Contains(sql, "->") || strings.Contains(sql, "<=>") ||
			words.has(wordSubstr|wordTrim|wordIf|wordFilter|wordDistinct|wordDecode|wordEqual) ||
			// adaptShape, for the targets left.
			words.has(wordBig|wordBool|wordEvery|wordRole|wordNextSet|wordCurrval),
		// adaptClauses and adaptForm.
		clauses: windows || words.has(wordMaterialized|wordDuplicate) ||
			words.has(wordUpdate) && (updatesFrom(from) || to == dClickHouse) ||
			to == dClickHouse && words.has(wordDelete|wordOffset|wordAll) ||
			readsJoinedList(from) && !mysqlFamily(to) && words.has(wordJoin) && joinsList(sql) ||
			mysqlFamily(to) && starAfterComma(sql),
		names: src.nonASCII || to == dOracle && words.has(wordPublic) || holdsTargetWord(sql, from, to),
	}
}

// starAfterComma reports a * that may stand after another select-list item.
func starAfterComma(sql string) bool {
	return afterSpace(sql, '*', func(before string) bool { return strings.HasSuffix(before, ",") })
}

// joinsList reports a ( that may start a joined list of tables.
func joinsList(sql string) bool {
	return afterSpace(sql, '(', func(before string) bool {
		return len(before) >= 4 && hasPrefixFold(before[len(before)-4:], "join")
	})
}

// afterSpace reports a byte c where the text before it, without spaces, ends
// as ends wants or in what may be a comment.
func afterSpace(sql string, c byte, ends func(before string) bool) bool {
	comments := strings.Contains(sql, "--") || strings.Contains(sql, "#")
	for i := 0; ; i++ {
		k := strings.IndexByte(sql[i:], c)
		if k < 0 {
			return false
		}
		i += k
		j := i
		for j > 0 && isSpaceByte(sql[j-1]) {
			j--
		}
		if comments || j > 0 && sql[j-1] == '/' || ends(sql[:j]) {
			return true
		}
	}
}

// updatesFrom reports a source whose UPDATE ... FROM adaptUpdateFrom rewrites.
func updatesFrom(d keywords.SQLDialect) bool {
	return d == dPostgres || d == dSQLite || d == dSnowflake
}

// readsJoinedList reports a source where (a, b) can be joined.
func readsJoinedList(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == dSQLite || d == dGeneric
}

func trueLiteral() ast.Expression { return &ast.LiteralValue{Value: "TRUE", Type: "bool"} }

func intLiteral(s string) ast.Expression { return &ast.LiteralValue{Value: s, Type: "int"} }

func paren(e ast.Expression) ast.Expression { return &ast.ParenthesizedExpression{Expr: e} }

func negate(e ast.Expression) ast.Expression {
	return &ast.UnaryExpression{Operator: ast.Not, Expr: paren(e)}
}

// caseWhen is CASE WHEN cond THEN then [ELSE els] END.
func caseWhen(cond, then, els ast.Expression) *ast.CaseExpression {
	return &ast.CaseExpression{WhenClauses: []ast.WhenClause{{Condition: cond, Result: then}}, ElseClause: els}
}

// refuseGap records a refusal reported after the ones of the other checks.
func (w *hazardWalk) refuseGap(construct, hint string, pos models.Location) {
	w.lateSyntaxError(construct, hint, pos)
}

// noBooleans reports a target whose conditions are not values and whose
// values are not conditions: SQL Server, and Oracle before 23ai.
func (w *hazardWalk) noBooleans() bool { return lacksBooleans(w.from, w.to) }

func lacksBooleans(from, to keywords.SQLDialect) bool {
	return (to == dSQLServer || to == dOracle) && from != dSQLServer && from != dOracle
}

func (w *hazardWalk) adaptExpr(e ast.Expression) (ast.Expression, error) {
	switch x := e.(type) {
	case *ast.FunctionCall:
		return w.adaptCall(x), nil
	case *ast.BinaryExpression:
		return w.adaptBinary(x), nil
	case *ast.CaseExpression:
		if x.Value == nil {
			for i := range x.WhenClauses {
				w.condition(&x.WhenClauses[i].Condition)
			}
		}
	}
	return e, nil
}

func (w *hazardWalk) adaptCall(f *ast.FunctionCall) ast.Expression {
	if f.NameQuote != 0 {
		return f
	}
	name := strings.ToUpper(f.Name)
	if w.from != w.to && w.to != dGeneric {
		e := w.adaptShape(f, name)
		if e != ast.Expression(f) {
			return e
		}
		if w.to == dSQLServer {
			if e := w.adaptSQLServerCall(f, strings.ToUpper(f.Name)); e != ast.Expression(f) {
				return e
			}
		}
		name = strings.ToUpper(f.Name)
	}
	plain := f.Over == nil && f.Filter == nil && !f.Distinct
	switch {
	case name == "SUBSTRING" && plain:
		return w.adaptSubstring(f)
	case name == "TRIM" && w.to == dSQLServer && w.from != dSQLServer && len(f.Arguments) == 2:
		// SQL Server 2017 reads TRIM(chars FROM s), which trims both ends;
		// the word BOTH needs 2022.
		if k, ok := f.Arguments[0].(*ast.KeywordArgument); ok && k.Keyword == "BOTH" && k.Value != nil {
			f.Arguments[0] = k.Value
		}
		return f
	case name == "IF" && len(f.Arguments) == 3 && plain && (w.to == dSQLServer || w.to == dOracle) &&
		(mysqlFamily(w.from) || w.from == dClickHouse):
		cond := f.Arguments[0]
		w.condition(&cond)
		if w.from != dClickHouse && !w.noBooleans() {
			return f
		}
		return caseWhen(cond, f.Arguments[1], f.Arguments[2])
	case name == "MULTIIF" && w.from == dClickHouse && w.to != dClickHouse && plain &&
		len(f.Arguments) >= 3 && len(f.Arguments)%2 == 1:
		c := &ast.CaseExpression{ElseClause: f.Arguments[len(f.Arguments)-1], Pos: f.Pos}
		for i := 0; i+1 < len(f.Arguments); i += 2 {
			cond := f.Arguments[i]
			w.condition(&cond)
			c.WhenClauses = append(c.WhenClauses, ast.WhenClause{Condition: cond, Result: f.Arguments[i+1]})
		}
		return c
	case (name == "COUNTIF" && w.from == dClickHouse && w.to != dClickHouse ||
		name == "COUNT_IF" && w.from == dSnowflake) && len(f.Arguments) == 1 && !f.Distinct && f.Filter == nil:
		cond := f.Arguments[0]
		w.condition(&cond)
		f.Name, f.Arguments = "COUNT", []ast.Expression{caseWhen(cond, intLiteral("1"), nil)}
		return f
	}
	if f.Filter != nil && (mysqlFamily(w.to) || w.to == dSQLServer || w.to == dOracle) {
		w.adaptFilter(f, name)
	}
	return f
}

// adaptFilter writes agg(x) FILTER (WHERE c) as agg(CASE WHEN c THEN x END),
// which is the same for the aggregates that skip NULL.
func (w *hazardWalk) adaptFilter(f *ast.FunctionCall, name string) {
	switch name {
	case "COUNT", "SUM", "AVG", "MIN", "MAX":
	default:
		w.refuseGap(name+"() FILTER (WHERE ...)", "filter the rows in a subquery before aggregating", f.Pos)
		return
	}
	if len(f.Arguments) != 1 {
		w.refuseGap(name+"() FILTER (WHERE ...)", "write the condition as CASE inside the aggregate", f.Pos)
		return
	}
	arg := f.Arguments[0]
	if isStar(arg) {
		arg = intLiteral("1")
	}
	cond := f.Filter
	w.condition(&cond)
	f.Arguments = []ast.Expression{caseWhen(cond, arg, nil)}
	f.Filter = nil
}

func isStar(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.StarExpression:
		return true
	case *ast.Identifier:
		return x.Name == "*" && x.Table == ""
	}
	return false
}

func (w *hazardWalk) adaptBinary(b *ast.BinaryExpression) ast.Expression {
	if b.CustomOp != nil {
		return b
	}
	switch op := strings.ToUpper(b.Operator); op {
	case "IS DISTINCT FROM", "IS NOT DISTINCT FROM":
		distinct := (op == "IS DISTINCT FROM") != b.Not
		switch {
		case mysqlFamily(w.to):
			eq := &ast.BinaryExpression{Left: b.Left, Operator: "<=>", Right: b.Right, Pos: b.Pos}
			if distinct {
				return negate(eq)
			}
			return paren(eq)
		case w.to == dOracle && w.from != dOracle:
			// DECODE treats two NULLs as equal.
			result := "1"
			if distinct {
				result = "0"
			}
			return &ast.BinaryExpression{Operator: "=", Pos: b.Pos, Right: intLiteral(result),
				Left: &ast.FunctionCall{Name: "DECODE", Arguments: []ast.Expression{b.Left, b.Right, intLiteral("1"), intLiteral("0")}}}
		case w.to == dSQLServer && w.from != dSQLServer:
			// SQL Server 2019 has no IS DISTINCT FROM; EXCEPT and
			// INTERSECT treat two NULLs as equal.
			set := "INTERSECT"
			if distinct {
				set = "EXCEPT"
			}
			if hasAggregate(b.Left) || hasAggregate(b.Right) {
				w.refuseGap("IS DISTINCT FROM with an aggregate", "compute the aggregate in a subquery first", b.Pos)
				return b
			}
			return &ast.ExistsExpression{Subquery: &ast.SetOperation{Operator: set,
				Left:  &ast.SelectStatement{Columns: []ast.Expression{b.Left}},
				Right: &ast.SelectStatement{Columns: []ast.Expression{b.Right}}}}
		}
	case "=", "<>", "!=", "<", ">", "<=", ">=":
		// A condition compared with a value is itself used as a value.
		b.Left = w.conditionValue(b.Left, b.Pos)
		b.Right = w.conditionValue(b.Right, b.Pos)
	case "->", "->>":
		switch {
		case w.to == dMariaDB && w.from == dMySQL:
			// MySQL defines col->path as JSON_EXTRACT and ->> as
			// JSON_UNQUOTE of it; MariaDB has the functions only.
			path, ok := b.Right.(*ast.LiteralValue)
			if s, isString := pathString(path, ok); isString && strings.HasPrefix(s, "$") {
				var out ast.Expression = &ast.FunctionCall{Name: "JSON_EXTRACT", Arguments: []ast.Expression{b.Left, b.Right}, Pos: b.Pos}
				if op == "->>" {
					out = &ast.FunctionCall{Name: "JSON_UNQUOTE", Arguments: []ast.Expression{out}, Pos: b.Pos}
				}
				return out
			}
			w.refuseGap("JSON operator "+op, "use JSON_EXTRACT and JSON_UNQUOTE", b.Pos)
		case w.to == dMariaDB && w.from != dMariaDB, w.to == dSQLServer, w.to == dOracle && w.from != dOracle:
			w.refuseGap("JSON operator "+op, "use JSON_VALUE for a scalar or JSON_QUERY for an object or array", b.Pos)
		case w.to != w.from && !w.arrowPathReads(b):
			hint := "the target takes a key or an array index, not a path: write " + op + " 'key', once per level"
			if w.to == dMySQL {
				hint = "MySQL takes a path on a column: write column" + op + "'$.key', and note that ->> returns 'null' for a JSON null"
			}
			w.refuseGap("JSON operator "+op+" with this right side", hint, b.Pos)
		}
	}
	return b
}

// arrowPathReads reports whether the target reads the right side of a -> or
// ->> as the source does. PostgreSQL takes a key or an index, MySQL a path that
// starts with $ after a column, and SQLite either.
func (w *hazardWalk) arrowPathReads(b *ast.BinaryExpression) bool {
	lit, ok := b.Right.(*ast.LiteralValue)
	s, isString := pathString(lit, ok)
	path := isString && strings.HasPrefix(s, "$")
	switch w.to {
	case dMySQL:
		_, column := b.Left.(*ast.Identifier)
		return path && column && w.from != dPostgres
	case dPostgres:
		return !path || (w.from != dMySQL && w.from != dSQLite)
	case dSQLite:
		return !path || w.from != dPostgres
	}
	return true
}

func pathString(l *ast.LiteralValue, ok bool) (string, bool) {
	if !ok || l == nil || !strings.EqualFold(l.Type, "string") {
		return "", false
	}
	s, ok := l.Value.(string)
	return s, ok
}

func hasAggregate(e ast.Expression) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if f, ok := n.(*ast.FunctionCall); ok {
			found = found || f.Over != nil || slices.Contains([]string{"COUNT", "SUM", "AVG", "MIN", "MAX"}, strings.ToUpper(f.Name))
		}
		return !found
	})
	return found
}

// isCondition reports an expression that is true, false or unknown, as
// against a value.
func isCondition(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.BinaryExpression:
		switch strings.ToUpper(x.Operator) {
		case "+", "-", "*", "/", "%", "||", "&", "|", "^", "<<", ">>", "->", "->>", "#>", "#>>", "DIV", "MOD":
			return false
		}
		return x.CustomOp == nil
	case *ast.UnaryExpression:
		return x.Operator == ast.Not
	case *ast.InExpression, *ast.BetweenExpression, *ast.ExistsExpression, *ast.IsPredicateExpression,
		*ast.AnyExpression, *ast.AllExpression, *ast.AnyAllExpression:
		return true
	case *ast.ParenthesizedExpression:
		return isCondition(x.Expr)
	}
	return false
}

// condition rewrites a boolean value used as a condition (WHERE active) for a
// target that has none: a number or bit is true when it is not zero.
func (w *hazardWalk) condition(slot *ast.Expression) {
	if !w.noBooleans() || *slot == nil {
		return
	}
	switch x := (*slot).(type) {
	case *ast.Identifier:
		if x.Name != "*" {
			*slot = &ast.BinaryExpression{Left: x, Operator: "<>", Right: intLiteral("0"), Pos: x.Pos}
		}
	case *ast.CastExpression:
		switch strings.ToUpper(x.Type) {
		case "BOOLEAN", "BOOL", "BIT":
			*slot = &ast.BinaryExpression{Left: x, Operator: "<>", Right: intLiteral("0")}
		}
	case *ast.LiteralValue:
		if strings.EqualFold(x.Type, "bool") || strings.EqualFold(x.Type, "boolean") {
			want := "0"
			if s, ok := x.Value.(string); ok && strings.EqualFold(s, "TRUE") || x.Value == true {
				want = "1"
			}
			*slot = &ast.BinaryExpression{Left: intLiteral("1"), Operator: "=", Right: intLiteral(want)}
		}
	case *ast.ParenthesizedExpression:
		w.condition(&x.Expr)
	case *ast.UnaryExpression:
		if x.Operator == ast.Not {
			w.condition(&x.Expr)
		}
	case *ast.BinaryExpression:
		if op := strings.ToUpper(x.Operator); op == "AND" || op == "OR" {
			w.condition(&x.Left)
			w.condition(&x.Right)
		}
	}
}

// conditionValue writes a condition used as a value (SELECT a > 0) as CASE,
// keeping unknown as NULL.
func (w *hazardWalk) conditionValue(e ast.Expression, pos models.Location) ast.Expression {
	if !w.noBooleans() || !isCondition(e) || numericOperands(e) {
		return e
	}
	// Writing the condition twice doubles it at every level of nesting.
	if tooLargeToRepeat(e) {
		w.refuseGap("large condition used as a value", "compute it in a CASE expression in the source", pos)
		return e
	}
	w.condition(&e)
	if neverUnknown(e) {
		return caseWhen(e, intLiteral("1"), intLiteral("0"))
	}
	// The condition is written twice; a placeholder or a volatile function
	// would then be read twice.
	if !repeatableCondition(e) {
		w.refuseGap("condition used as a value", "write it as CASE WHEN ... THEN 1 ELSE 0 END", pos)
		return e
	}
	again, ok := cloneExpression(e)
	if !ok {
		w.refuseGap("condition used as a value", "write it as CASE WHEN ... THEN 1 ELSE 0 END", pos)
		return e
	}
	c := caseWhen(e, intLiteral("1"), nil)
	c.WhenClauses = append(c.WhenClauses, ast.WhenClause{Condition: negate(again), Result: intLiteral("0")})
	return c
}

func neverUnknown(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.ExistsExpression:
		return true
	case *ast.BinaryExpression:
		return strings.EqualFold(x.Operator, "IS NULL")
	case *ast.ParenthesizedExpression:
		return neverUnknown(x.Expr)
	}
	return false
}

// repeatableCondition reports whether e can be written twice: it holds no
// placeholder and no call to a volatile function.
func repeatableCondition(e ast.Expression) bool {
	ok := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FunctionCall:
			switch strings.ToUpper(x.Name) {
			case "RAND", "RANDOM", "NEWID", "UUID", "NEXTVAL", "CLOCK_TIMESTAMP", "SYSDATE":
				ok = false
			}
		case *ast.LiteralValue:
			if x.Type == "placeholder" {
				ok = false
			}
		}
		return ok
	})
	return ok
}

func (w *hazardWalk) adaptConditions(s *ast.SelectStatement) {
	w.condition(&s.Where)
	w.condition(&s.Having)
	for i := range s.Joins {
		w.condition(&s.Joins[i].Condition)
	}
	for i, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok {
			a.Expr = w.conditionValue(a.Expr, s.Pos)
			continue
		}
		s.Columns[i] = w.conditionValue(c, s.Pos)
	}
}

// inlineWindows writes each use of a named window with its definition: SQL
// Server has WINDOW only from 2022 and Oracle from 21c.
func (w *hazardWalk) inlineWindows(s *ast.SelectStatement) {
	if len(s.Windows) == 0 || w.to != dSQLServer && w.to != dOracle || w.from == w.to {
		return
	}
	var resolve func(spec ast.WindowSpec, depth int) (ast.WindowSpec, bool)
	resolve = func(spec ast.WindowSpec, depth int) (ast.WindowSpec, bool) {
		base := spec.BaseWindow
		if base == "" {
			return spec, true
		}
		for _, d := range s.Windows {
			if !strings.EqualFold(d.Name, base) || depth > len(s.Windows) {
				continue
			}
			b, ok := resolve(d, depth+1)
			if !ok {
				return spec, false
			}
			spec.BaseWindow, spec.BaseWindowQuote = "", 0
			if len(spec.PartitionBy) == 0 {
				spec.PartitionBy = b.PartitionBy
			}
			if len(spec.OrderBy) == 0 {
				spec.OrderBy = b.OrderBy
			}
			if spec.FrameClause == nil {
				spec.FrameClause = b.FrameClause
			}
			return spec, true
		}
		return spec, false
	}
	all := true
	for _, root := range append(slices.Clone(s.Columns), orderExpressions(s)...) {
		ast.Inspect(root, func(n ast.Node) bool {
			if _, nested := n.(*ast.SelectStatement); nested {
				return false
			}
			f, ok := n.(*ast.FunctionCall)
			if !ok || f.Over == nil {
				return true
			}
			use := *f.Over
			if use.Name != "" {
				use = ast.WindowSpec{BaseWindow: use.Name}
			}
			if use.BaseWindow == "" {
				return true
			}
			if merged, ok := resolve(use, 0); ok {
				merged.Name, merged.NameQuote = "", 0
				// Each use gets its own nodes: a shared one would be
				// released to the pools twice.
				if c, ok := cloneValue(reflect.ValueOf(merged), map[uintptr]reflect.Value{}); ok {
					own := c.Interface().(ast.WindowSpec)
					f.Over = &own
				} else {
					all = false
				}
			} else {
				all = false
			}
			return true
		})
	}
	if all {
		s.Windows = nil
	}
}

func orderExpressions(s *ast.SelectStatement) []ast.Expression {
	out := make([]ast.Expression, len(s.OrderBy))
	for i := range s.OrderBy {
		out[i] = s.OrderBy[i].Expression
	}
	return out
}

// adaptStatement rewrites whole statements.
func (w *hazardWalk) adaptStatement(stmt ast.Statement) {
	switch s := stmt.(type) {
	case *ast.TransactionStatement:
		words := sqlWords(s.Text)
		if w.to == dSQLServer && w.from != dSQLServer && len(words) > 0 && words[0] == "BEGIN" {
			switch strings.Join(words[1:], " ") {
			case "", "WORK", "TRANSACTION", "DEFERRED", "DEFERRED TRANSACTION":
				s.Action, s.Text = "BEGIN", "BEGIN TRANSACTION"
			}
		}
	case *ast.UseStatement:
		words := sqlWords(s.Text)
		if (mysqlFamily(w.to) || w.to == dClickHouse || w.to == dSQLServer) && s.ObjectKind == "DATABASE" {
			s.ObjectKind, s.Text = "", "USE "+s.Name
		} else if (mysqlFamily(w.to) || w.to == dClickHouse || w.to == dSQLServer) && len(words) == 3 && words[1] == "DATABASE" {
			fields := strings.Fields(s.Text)
			name := strings.TrimSuffix(fields[len(fields)-1], ";")
			s.Name, s.Text = name, "USE "+name
		}
	case *ast.UtilityStatement:
		words := sqlWords(s.Text)
		if mysqlFamily(w.to) && !mysqlFamily(w.from) && s.Kind == "ANALYZE" && len(words) == 2 && words[1] != "TABLE" {
			fields := strings.Fields(s.Text)
			s.Text = "ANALYZE TABLE " + strings.TrimSuffix(fields[1], ";")
		}
	case *ast.InsertStatement:
		if s.DefaultValues && mysqlFamily(w.to) {
			// INSERT INTO t () VALUES () inserts one row of defaults.
			s.DefaultValues, s.EmptyColumnList, s.Values = false, true, [][]ast.Expression{{}}
		}
	}
}

// numericOperands reports an AND / OR chain over numbers, such as 1 OR 1,
// which is not a condition in the source and is left as written.
func numericOperands(e ast.Expression) bool {
	for {
		switch x := e.(type) {
		case *ast.BinaryExpression:
			if op := strings.ToUpper(x.Operator); op != "AND" && op != "OR" {
				return false
			}
			e = x.Left
		case *ast.LiteralValue:
			return strings.EqualFold(x.Type, "int") || strings.EqualFold(x.Type, "float")
		default:
			return false
		}
	}
}

func tooLargeToRepeat(e ast.Expression) bool {
	nodes := 0
	ast.Inspect(e, func(ast.Node) bool {
		nodes++
		return nodes <= 1000
	})
	return nodes > 1000
}
