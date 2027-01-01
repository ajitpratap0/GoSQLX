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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Calls and subqueries ClickHouse reads differently from the other engines.
// The results were compared on ClickHouse 26.12.

// hashForm says what d's MD5 and SHA1 return.
type hashForm uint8

const (
	hashNone  hashForm = iota // no such function, or not known
	hashText                  // lower-case hexadecimal text
	hashBytes                 // the bytes
)

// hashOf reads the vendors' manuals:
//
//	https://www.postgresql.org/docs/17/functions-string.html (MD5 only)
//	https://dev.mysql.com/doc/refman/8.4/en/encryption-functions.html
//	https://docs.snowflake.com/en/sql-reference/functions/md5
//	https://docs.aws.amazon.com/redshift/latest/dg/r_MD5.html
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/hash_functions
//	https://clickhouse.com/docs/sql-reference/functions/hash-functions
func hashOf(d keywords.SQLDialect, name string) hashForm {
	switch d {
	case dPostgres:
		if name == "MD5" {
			return hashText
		}
	case dSnowflake, dRedshift:
		if name != "SHA" {
			return hashText
		}
	case dMySQL, dMariaDB:
		return hashText
	case dClickHouse, dBigQuery:
		if name != "SHA" {
			return hashBytes
		}
	}
	return hashNone
}

// translateHash keeps the hexadecimal text or the bytes that MD5(x) and
// SHA1(x) return.
//
// MySQL:      MD5(x)
// ClickHouse: lower(hex(MD5(x)))
func translateHash(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) ast.Expression {
	source := hashOf(from, name)
	if name == "SHA" {
		name = "SHA1"
	}
	target := hashOf(to, name)
	if len(f.Arguments) != 1 || source == hashNone || target == hashNone {
		return f
	}
	if target == hashBytes || !strings.EqualFold(f.Name, name) {
		f.Name = name // ClickHouse's names are case-sensitive
	}
	if source == target {
		return f
	}
	if source == hashText {
		if to == dBigQuery {
			return call("TO_HEX", f)
		}
		return call("lower", call("hex", f))
	}
	switch to {
	case dPostgres:
		return call("DECODE", f, stringLiteralOf("hex"))
	case dSnowflake:
		f.Name = name + "_BINARY"
		return f
	case dRedshift:
		return call("FROM_HEX", f)
	}
	return call("UNHEX", f)
}

// translateHashText writes the hexadecimal text of a hash that returns bytes in
// the source. Its argument is already translated.
//
// ClickHouse: hex(MD5(x))
// PostgreSQL: UPPER(MD5(x))
func translateHashText(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) ast.Expression {
	if len(f.Arguments) != 1 || name != hexName(from) {
		return f
	}
	h, ok := f.Arguments[0].(*ast.FunctionCall)
	if !ok || h == nil || h.NameQuote != 0 || len(h.Arguments) == 0 {
		return f
	}
	var text ast.Expression
	switch h.Name {
	case "DECODE", "FROM_HEX", "UNHEX":
		inner, ok := h.Arguments[0].(*ast.FunctionCall)
		if !ok || inner == nil || hashOf(to, strings.ToUpper(inner.Name)) != hashText {
			return f
		}
		text = inner
	case "MD5_BINARY", "SHA1_BINARY":
		if to != dSnowflake {
			return f
		}
		h.Name = strings.TrimSuffix(h.Name, "_BINARY")
		text = h
	case "MD5", "SHA1":
		switch to {
		case dBigQuery:
			text = call("TO_HEX", h)
		case dClickHouse:
			text = call("lower", call("hex", h))
		default:
			return f
		}
	default:
		return f
	}
	if name == "HEX" {
		return call("UPPER", text)
	}
	return text
}

// hexName is the function of an engine with byte hashes that writes them as
// text: hex in upper case, TO_HEX in lower case.
func hexName(d keywords.SQLDialect) string {
	switch d {
	case dClickHouse:
		return "HEX"
	case dBigQuery:
		return "TO_HEX"
	}
	return ""
}

func call(name string, args ...ast.Expression) *ast.FunctionCall {
	return &ast.FunctionCall{Name: name, Arguments: args}
}

// matchesCaseInINSTR reports that d's INSTR compares letters exactly.
func matchesCaseInINSTR(d keywords.SQLDialect) bool {
	return d == dOracle || d == dSQLite || d == dBigQuery
}

// translateInstr keeps the letter case INSTR compares by: ClickHouse's ignores
// it, its position does not.
func translateInstr(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	switch {
	case to == dClickHouse && matchesCaseInINSTR(from):
		if len(f.Arguments) != 2 {
			return nil, &UnsupportedConstructError{Construct: "INSTR with a start position", Pos: f.Pos, Target: to,
				Hint: "ClickHouse's INSTR ignores letter case; use position(s, x, start) for a start of 1 or more"}
		}
		f.Name = "position"
	case from == dClickHouse && matchesCaseInINSTR(to) && len(f.Arguments) == 2:
		f.Arguments = []ast.Expression{call("LOWER", f.Arguments[0]), call("LOWER", f.Arguments[1])}
	}
	return f, nil
}

// hasNestedSelect reports that sql may hold a subquery.
func hasNestedSelect(sql string) bool {
	i := indexFold(sql, "select")
	return i >= 0 && indexFold(sql[i+len("select"):], "select") >= 0
}

// translateEmptyCount keeps the 0 of a correlated COUNT without a matching row;
// ClickHouse returns NULL for the whole subquery there.
//
// Source:     (SELECT COUNT(*) FROM o WHERE o.user_id = u.id)
// ClickHouse: ifNull((SELECT COUNT(*) FROM o WHERE o.user_id = u.id), 0)
func translateEmptyCount(q *ast.SubqueryExpression) (ast.Expression, error) {
	s, ok := q.Subquery.(*ast.SelectStatement)
	if !ok || s == nil || q.Bare || len(s.Columns) != 1 || len(s.GroupBy) > 0 || s.Having != nil || s.Limit != nil ||
		s.Offset != nil || s.Fetch != nil || s.Top != nil || len(s.From) == 0 {
		return q, nil
	}
	out := s.Columns[0]
	if a, ok := out.(*ast.AliasedExpression); ok && a != nil {
		out = a.Expr
	}
	empty, known := valueWithoutRows(out)
	if known && empty == nil {
		return q, nil
	}
	qualified, bare := outerNames(s)
	if !qualified && (!bare || !known) {
		return q, nil
	}
	if !known {
		return nil, &UnsupportedConstructError{Construct: "correlated subquery computing with an aggregate", Pos: q.Pos, Target: dClickHouse,
			Hint: "ClickHouse returns NULL when no row matches; select the aggregate alone and compute around the subquery"}
	}
	return call("ifNull", q, empty), nil
}

// valueWithoutRows returns the value of an output column of an aggregate query
// that reads no row, nil for NULL or for a query without an aggregate. known is
// false when it takes a computation.
func valueWithoutRows(e ast.Expression) (value ast.Expression, known bool) {
	if x, ok := withoutParens(e).(*ast.FunctionCall); ok {
		if x == nil || x.Over != nil {
			return nil, true
		}
		switch strings.ToUpper(x.Name) {
		case "COUNT", "COUNT_BIG", "REGR_COUNT", "APPROX_COUNT_DISTINCT":
			return intLiteral("0"), true
		case "COALESCE", "IFNULL", "NVL":
			if !holdsAggregate(x) {
				return nil, true
			}
			for _, a := range x.Arguments {
				if l, ok := a.(*ast.LiteralValue); ok && l != nil && l.Type != "placeholder" && l.Type != "null" {
					return l, true
				}
				if v, known := valueWithoutRows(a); !known || v != nil {
					return v, known
				}
				if !holdsAggregate(a) {
					return nil, false // a column of the outer row
				}
			}
			return nil, true
		}
	}
	// Everything else is NULL, unless it computes with a count or tests for
	// NULL.
	plain := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch y := n.(type) {
		case *ast.CaseExpression:
			plain = false
		case *ast.FunctionCall:
			switch strings.ToUpper(y.Name) {
			case "COUNT", "COUNT_BIG", "REGR_COUNT", "APPROX_COUNT_DISTINCT", "COALESCE", "IFNULL", "NVL", "NVL2", "CONCAT":
				plain = false
			}
		case *ast.SubqueryExpression:
			return false
		}
		return plain
	})
	return nil, plain || !holdsAggregate(e)
}

func withoutParens(e ast.Expression) ast.Expression {
	for {
		p, ok := e.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			return e
		}
		e = p.Expr
	}
}

func holdsAggregate(e ast.Expression) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch y := n.(type) {
		case *ast.FunctionCall:
			switch strings.ToUpper(y.Name) {
			case "COUNT", "COUNT_BIG", "REGR_COUNT", "APPROX_COUNT_DISTINCT", "SUM", "MIN", "MAX", "AVG",
				"STDDEV", "STDDEV_SAMP", "STDDEV_POP", "VARIANCE", "VAR_SAMP", "VAR_POP", "STRING_AGG", "GROUP_CONCAT", "LISTAGG":
				found = found || y.Over == nil
			}
		case *ast.SubqueryExpression:
			return false
		}
		return !found
	})
	return found
}

// outerNames reports whether the query names a table it does not read, and
// whether its conditions hold a name without a table, which can be a column of
// the outer query.
func outerNames(s *ast.SelectStatement) (qualified, bare bool) {
	inner := map[string]bool{}
	ast.Inspect(s, func(n ast.Node) bool {
		if t, ok := n.(*ast.TableReference); ok && t != nil {
			name := t.Alias
			if name == "" {
				name = t.Name[strings.LastIndexByte(t.Name, '.')+1:]
			}
			inner[strings.ToLower(name)] = true
		}
		return true
	})
	conditions := make([]ast.Node, 0, 1+len(s.Joins))
	if s.Where != nil {
		conditions = append(conditions, s.Where)
	}
	for i := range s.Joins {
		if s.Joins[i].Condition != nil {
			conditions = append(conditions, s.Joins[i].Condition)
		}
	}
	for _, c := range conditions {
		ast.Inspect(c, func(n ast.Node) bool {
			if id, ok := n.(*ast.Identifier); ok && id != nil && id.Name != "*" {
				if id.Table == "" {
					bare = true
				} else if !inner[strings.ToLower(id.Table[strings.LastIndexByte(id.Table, '.')+1:])] {
					qualified = true
				}
			}
			return true
		})
	}
	return qualified, bare
}
