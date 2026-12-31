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

package security

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// add appends a finding at pos when it meets the severity threshold.
func (s *Scanner) add(result *ScanResult, f Finding, pos models.Location) {
	if !s.shouldInclude(f.Severity) {
		return
	}
	f.Line, f.Column = pos.Line, pos.Column
	result.Findings = append(result.Findings, f)
}

// scanTableReference checks a function-call table reference such as
// ClickHouse FROM url(...) or PostgreSQL FROM generate_series(...): the
// function name is checked against the out-of-band table functions. A call
// whose first argument is a string literal names a fixed location and is not a
// finding; a concatenation, parameter or column makes the location dynamic.
// Inspect separately visits the FunctionCall and its arguments.
func (s *Scanner) scanTableReference(ref *ast.TableReference, at models.Location, result *ScanResult) {
	if ref == nil || ref.TableFunc == nil {
		return
	}
	if risk, found := outOfBandTableFuncNames[strings.ToUpper(ref.TableFunc.Name)]; found {
		if args := ref.TableFunc.Arguments; len(args) > 0 && literalFixedFuncs[strings.ToLower(ref.TableFunc.Name)] {
			if lit, ok := unwrapParens(args[0]).(*ast.LiteralValue); ok && strings.EqualFold(lit.Type, "string") {
				return
			}
		}
		pos := ref.TableFunc.Pos
		if pos.Line == 0 {
			pos = at
		}
		s.add(result, Finding{
			Severity:    SeverityCritical,
			Pattern:     PatternOutOfBand,
			Description: "Out-of-band table function with a non-literal argument: " + ref.TableFunc.Name,
			Risk:        risk,
			Suggestion:  "Block table functions that reach files, URLs or other servers, or use an allowlist",
		}, pos)
	}
}

// literalText returns the text of a literal value; the parser stores it as a
// string, which is returned without formatting.
func literalText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// literalTypeKind classifies a LiteralValue type name, ignoring ASCII case
// without allocating: ckNum for numbers, ckStr, ckNull, ckIdent for booleans
// and ckNone for anything else.
func literalTypeKind(t string) constKind {
	for _, n := range [...]string{"int", "integer", "float", "decimal", "number", "numeric", "real"} {
		if equalFoldLower(t, n) {
			return ckNum
		}
	}
	switch {
	case equalFoldLower(t, "bool"), equalFoldLower(t, "boolean"):
		return ckIdent
	case equalFoldLower(t, "string"):
		return ckStr
	case equalFoldLower(t, "null"):
		return ckNull
	}
	return ckNone
}

// astConst converts an expression into a constant operand.
func astConst(e ast.Expression) (constVal, bool) {
	switch n := unwrapParens(e).(type) {
	case *ast.LiteralValue:
		if n == nil {
			return constVal{}, false
		}
		text := literalText(n.Value)
		switch literalTypeKind(n.Type) {
		case ckNum:
			f, ok := parseNumber(text)
			return constVal{kind: ckNum, num: f}, ok
		case ckIdent: // boolean
			if strings.EqualFold(text, "true") {
				return constVal{kind: ckNum, num: 1}, true
			}
			return constVal{kind: ckNum, num: 0}, true
		case ckStr:
			return constVal{kind: ckStr, str: text}, true
		case ckNull:
			return constVal{kind: ckNull}, true
		}
	case *ast.UnaryExpression:
		if n == nil || n.Operator != ast.Minus && n.Operator != ast.Plus {
			return constVal{}, false
		}
		c, ok := astConst(n.Expr)
		if !ok || c.kind != ckNum {
			return constVal{}, false
		}
		if n.Operator == ast.Minus {
			c.num = -c.num
		}
		return c, true
	case *ast.BinaryExpression:
		if n == nil {
			return constVal{}, false
		}
		switch n.Operator {
		case "+", "-", "*":
			a, ok1 := astConst(n.Left)
			b, ok2 := astConst(n.Right)
			if !ok1 || !ok2 || a.kind != ckNum || b.kind != ckNum {
				return constVal{}, false
			}
			switch n.Operator {
			case "+":
				a.num += b.num
			case "-":
				a.num -= b.num
			default:
				a.num *= b.num
			}
			return a, true
		}
	case *ast.Identifier:
		if n == nil || n.Name == "" {
			return constVal{}, false
		}
		path := strings.ToLower(n.Name)
		if n.Table != "" {
			path = strings.ToLower(n.Table) + "." + path
		}
		return constVal{kind: ckIdent, str: path}, true
	}
	return constVal{}, false
}

// operandShape is the coarse form of a comparison operand, read from its node
// type alone. astConst can turn only an identifier (shIdent) or a literal,
// signed value or arithmetic (shConst) into a constant, and cmpConst decides a
// comparison only between two identifiers or two non-identifier constants.
// Operands of different shapes, or of shape shOther, can therefore never fold
// to a known result, and astConstTrue skips the constant conversion for them.
type operandShape uint8

const (
	shOther operandShape = iota
	shIdent
	shConst
)

func astOperandShape(e ast.Expression) operandShape {
	switch unwrapParens(e).(type) {
	case *ast.Identifier:
		return shIdent
	case *ast.LiteralValue, *ast.UnaryExpression, *ast.BinaryExpression:
		return shConst
	}
	return shOther
}

// sameFoldableShape reports whether a and b may compare to a known result.
func sameFoldableShape(a, b ast.Expression) bool {
	sa := astOperandShape(a)
	return sa != shOther && sa == astOperandShape(b)
}

// differentColumns reports whether a and b are column references that plainly
// name different columns, as in most join conditions. It answers without
// building the lower-cased paths astConst compares; false means "not sure".
func differentColumns(a, b ast.Expression) bool {
	x, ok1 := unwrapParens(a).(*ast.Identifier)
	y, ok2 := unwrapParens(b).(*ast.Identifier)
	if !ok1 || !ok2 || x == nil || y == nil || (x.Table == "") != (y.Table == "") {
		return false
	}
	// A dotted name could spell the same path split differently.
	if strings.IndexByte(x.Name, '.') >= 0 || strings.IndexByte(y.Name, '.') >= 0 {
		return false
	}
	return !strings.EqualFold(x.Name, y.Name) || !strings.EqualFold(x.Table, y.Table)
}

// upperOp returns strings.ToUpper(op), answering the operators the parser
// emits in canonical form without scanning them.
func upperOp(op string) string {
	switch op {
	case "=", "<>", "!=", "<", ">", "<=", ">=", "AND", "OR", "||", "&&", "LIKE", "IS NULL":
		return op
	}
	return strings.ToUpper(op)
}

// astConstTrue reports whether e is a boolean expression that is always true
// whatever the data: a comparison of equal or ordered constants (1=1, 2>1,
// 'a'='a'), col = col, LIKE, BETWEEN and IN over constants, and AND and NOT of
// such terms. bare is set for a lone TRUE, FALSE or number. OR is not folded: an
// OR with a constant-true operand is reported at that OR.
func astConstTrue(e ast.Expression) (isTrue, bare bool) {
	value, known, bare := astConstBool(e)
	return known && value, bare
}

// astConstBool evaluates a boolean expression whose outcome does not depend on
// data. known is false when it does.
func astConstBool(e ast.Expression) (value, known, bare bool) {
	switch n := unwrapParens(e).(type) {
	case *ast.LiteralValue:
		c, ok := astConst(n)
		return c.num != 0, ok && c.kind == ckNum, true
	case *ast.BinaryExpression:
		if n == nil {
			return false, false, false
		}
		op := upperOp(n.Operator)
		switch op {
		case "AND", "&&":
			l, known, lb := astConstBool(n.Left)
			if !known {
				return false, false, false
			}
			r, known, rb := astConstBool(n.Right)
			return l && r, known, lb && rb
		case "=", "==", "<=>", "<>", "!=", "<", ">", "<=", ">=":
			if !sameFoldableShape(n.Left, n.Right) {
				return false, false, false
			}
			if differentColumns(n.Left, n.Right) {
				return false, false, false
			}
			a, ok1 := astConst(n.Left)
			b, ok2 := astConst(n.Right)
			if !ok1 || !ok2 {
				return false, false, false
			}
			v, known := cmpConst(a, op, b)
			return v, known, false
		case "LIKE", "ILIKE":
			if astOperandShape(n.Left) != shConst || astOperandShape(n.Right) != shConst {
				return false, false, false
			}
			a, ok1 := astConst(n.Left)
			b, ok2 := astConst(n.Right)
			if !ok1 || !ok2 || b.kind != ckStr || a.kind != ckStr && a.kind != ckNum {
				return false, false, false
			}
			subject := a.str
			if a.kind == ckNum {
				subject = strconv.FormatFloat(a.num, 'f', -1, 64)
			}
			return likeConst(subject, b.str) != n.Not, true, false
		case "IS NULL":
			if astOperandShape(n.Left) != shConst {
				return false, false, false
			}
			a, ok := astConst(n.Left)
			return (a.kind == ckNull) != n.Not, ok && a.kind != ckIdent, false
		}
	case *ast.UnaryExpression:
		if n == nil || n.Operator != ast.Not && n.Operator != ast.BangNot {
			return false, false, false
		}
		v, known, _ := astConstBool(n.Expr)
		return !v, known, false
	case *ast.BetweenExpression:
		if !sameFoldableShape(n.Expr, n.Lower) || !sameFoldableShape(n.Expr, n.Upper) {
			return false, false, false
		}
		a, ok1 := astConst(n.Expr)
		lo, ok2 := astConst(n.Lower)
		hi, ok3 := astConst(n.Upper)
		if !ok1 || !ok2 || !ok3 {
			return false, false, false
		}
		ge, k1 := cmpConst(a, ">=", lo)
		le, k2 := cmpConst(a, "<=", hi)
		return (ge && le) != n.Not, k1 && k2, false
	case *ast.InExpression:
		if n.Subquery != nil || len(n.List) == 0 || astOperandShape(n.Expr) != shConst {
			return false, false, false
		}
		a, ok := astConst(n.Expr)
		if !ok || a.kind != ckNum && a.kind != ckStr {
			return false, false, false
		}
		found := false
		for _, item := range n.List {
			v, ok := astConst(item)
			if !ok || v.kind != ckNum && v.kind != ckStr {
				return false, false, false
			}
			if eq, known := cmpConst(a, "=", v); known && eq {
				found = true
			}
		}
		return found != n.Not, true, false
	}
	return false, false, false
}

// scanCondition checks a boolean condition for always-true predicates. Only
// predicate contexts are passed in: WHERE, HAVING, JOIN ON and CASE WHEN
// conditions, never the assignments of SET, ON DUPLICATE KEY UPDATE, ON
// CONFLICT DO UPDATE or ALTER .. UPDATE. A constant-true operand of an OR
// makes the whole condition true (CRITICAL). A condition that is nothing but a
// constant comparison selects every row (CRITICAL, WHERE and HAVING only). A
// constant AND-ed after other terms changes nothing by itself but is the probe
// of a blind injection (MEDIUM); one that leads the condition is the 1=1
// query-builder idiom and is not reported. Inspect separately handles functions and nested statements.
func (s *Scanner) scanCondition(expr ast.Expression, at models.Location, whole bool, result *ScanResult) {
	s.scanConditionSev(expr, at, whole, SeverityCritical, result)
}

// scanReadCondition checks the filter of a SELECT. A constant-true filter that
// is the entire condition ("WHERE 1=1", the ORM builder idiom) selects rows
// the query would select anyway, so it is reported as MEDIUM; an OR-connected
// constant stays CRITICAL.
func (s *Scanner) scanReadCondition(expr ast.Expression, at models.Location, result *ScanResult) {
	s.scanConditionSev(expr, at, true, SeverityMedium, result)
}

// scanSelectWhere checks the WHERE of a SELECT. In a read-only statement a
// WHERE that is exactly the numeric "1 = 1" is the ORM query-builder idiom and
// is not reported; as a leading AND conjunct it is never reported anyway.
func (s *Scanner) scanSelectWhere(expr ast.Expression, at models.Location, readOnly bool, result *ScanResult) {
	if readOnly && astOneEqualsOne(expr) {
		return
	}
	s.scanReadCondition(expr, at, result)
}

// astOneEqualsOne reports whether e, inside grouping parentheses, is the
// comparison of the integer literals 1 = 1.
func astOneEqualsOne(e ast.Expression) bool {
	b, ok := unwrapParens(e).(*ast.BinaryExpression)
	if !ok || b == nil || b.Operator != "=" {
		return false
	}
	return astLiteralOne(b.Left) && astLiteralOne(b.Right)
}

func astLiteralOne(e ast.Expression) bool {
	v, ok := e.(*ast.LiteralValue)
	if !ok || v == nil {
		return false
	}
	if equalFoldLower(v.Type, "int") || equalFoldLower(v.Type, "integer") {
		return literalText(v.Value) == "1"
	}
	return false
}

func (s *Scanner) scanConditionSev(expr ast.Expression, at models.Location, whole bool, wholeSev Severity, result *ScanResult) {
	expr = unwrapParens(expr)
	if expr == nil {
		return
	}
	if whole {
		if isTrue, bare := astConstTrue(expr); isTrue && !bare {
			s.add(result, Finding{
				Severity:    wholeSev,
				Pattern:     PatternTautology,
				Description: "Always-true condition detected (tautology)",
				Risk:        "Authentication bypass via always-true condition",
				Suggestion:  tautologySuggestion,
			}, exprPos(expr, at))
			return
		}
	}
	if s.scanBoolTree(expr, at, result) || !s.shouldInclude(SeverityMedium) {
		return
	}
	if term, _ := findAndConstant(expr, true, false); term != nil {
		s.add(result, Finding{
			Severity:    SeverityMedium,
			Pattern:     PatternTautology,
			Description: "Always-true AND condition detected (tautology)",
			Risk:        andTautologyRisk,
			Suggestion:  tautologySuggestion,
		}, exprPos(term, at))
	}
}

// findAndConstant returns the first constant-true operand of an AND in e that
// does not lead its condition. lead is set while every term to the left of e
// in the same condition or parentheses is constant-true: "WHERE 1=1 AND x" and
// "(1=1 AND x)" are the query-builder idiom, but in "a OR 1=1 AND x" the
// constant does not lead. isTrue reports whether e itself is constant-true; it
// is only computed when operand is set, that is when e is an operand of AND.
func findAndConstant(e ast.Expression, lead, operand bool) (term ast.Expression, isTrue bool) {
	switch n := e.(type) {
	case *ast.ParenthesizedExpression:
		if n == nil {
			return nil, false
		}
		return findAndConstant(n.Expr, true, operand)
	case *ast.UnaryExpression:
		if n == nil {
			return nil, false
		}
		if term, _ = findAndConstant(n.Expr, true, false); term != nil {
			return term, false
		}
	case *ast.BinaryExpression:
		if n == nil {
			return nil, false
		}
		switch op := upperOp(n.Operator); {
		case op == "AND" || op == "&&":
			term, l := findAndConstant(n.Left, lead, true)
			if term != nil {
				return term, false
			}
			if l && !lead {
				return n.Left, false
			}
			lead = lead && l
			term, r := findAndConstant(n.Right, lead, true)
			if term != nil {
				return term, false
			}
			if r && !lead {
				return n.Right, false
			}
			return nil, l && r
		case op == "OR" || op == "||" && n.PipesOr:
			if term, _ := findAndConstant(n.Left, lead, false); term != nil {
				return term, false
			}
			term, _ := findAndConstant(n.Right, false, false)
			return term, false
		}
	}
	if operand {
		isTrue, _ = astConstTrue(e)
	}
	return nil, isTrue
}

// scanBoolTree finds OR nodes with a constant-true operand.
func (s *Scanner) scanBoolTree(expr ast.Expression, at models.Location, result *ScanResult) bool {
	switch e := unwrapParens(expr).(type) {
	case *ast.BinaryExpression:
		if e == nil {
			return false
		}
		op := upperOp(e.Operator)
		switch op {
		case "OR", "||":
			if op == "||" && !e.PipesOr {
				return false
			}
			for _, side := range []ast.Expression{e.Left, e.Right} {
				u := unwrapParens(side)
				if b, ok := u.(*ast.BinaryExpression); ok && strings.EqualFold(b.Operator, "OR") {
					continue
				}
				if isTrue, bare := astConstTrue(u); isTrue {
					_ = bare
					s.add(result, Finding{
						Severity:    SeverityCritical,
						Pattern:     PatternTautology,
						Description: "OR condition with tautology detected (e.g., OR 1=1)",
						Risk:        "Authentication bypass, unauthorized data access",
						Suggestion:  "Review and sanitize input parameters",
					}, exprPos(u, exprPos(e, at)))
					return true
				}
			}
			return s.scanBoolTree(e.Left, at, result) || s.scanBoolTree(e.Right, at, result)
		case "AND", "&&":
			return s.scanBoolTree(e.Left, at, result) || s.scanBoolTree(e.Right, at, result)
		}
	case *ast.UnaryExpression:
		if e != nil {
			return s.scanBoolTree(e.Expr, at, result)
		}
	}
	return false
}

// exprPos returns the first source position found in e, or fallback.
func exprPos(e ast.Expression, fallback models.Location) models.Location {
	switch n := e.(type) {
	case *ast.Identifier:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.FunctionCall:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.InExpression:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.BetweenExpression:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.CaseExpression:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.ParenthesizedExpression:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
	case *ast.UnaryExpression:
		if n != nil && n.Pos.Line > 0 {
			return n.Pos
		}
		if n != nil {
			return exprPos(n.Expr, fallback)
		}
	case *ast.BinaryExpression:
		if n != nil {
			if p := exprPos(n.Left, models.Location{}); p.Line > 0 {
				return p
			}
			return exprPos(n.Right, fallback)
		}
	}
	return fallback
}

// unwrapParens strips any number of enclosing ParenthesizedExpression nodes so
// that grouping parentheses, e.g. `OR (1 = 1)`, do not hide injection patterns.
func unwrapParens(expr ast.Expression) ast.Expression {
	for {
		p, ok := expr.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			return expr
		}
		expr = p.Expr
	}
}

// checkUnionInjection analyzes UNION for potential data extraction. It walks
// the whole set-operation tree and checks every SELECT that appears anywhere in
// the right-hand operand of a UNION (inUnionRight), including the leftmost
// SELECT of a parenthesized group such as "x UNION (SELECT ... UNION ...)".
// Each SELECT is visited exactly once, so no finding is reported twice.
func (s *Scanner) checkUnionInjection(stmt *ast.SetOperation, inUnionRight bool, at models.Location, result *ScanResult) {
	isUnion := strings.EqualFold(stmt.Operator, "UNION")
	s.checkUnionOperand(stmt.Left, inUnionRight, false, at, result)
	s.checkUnionOperand(stmt.Right, inUnionRight || isUnion, astLiteralOnly(stmt.Left), at, result)
}

// astLiteralOnly reports whether the rightmost SELECT of op reads no table,
// as in the row constructor "SELECT 1, 2 UNION ALL SELECT 3, 4".
func astLiteralOnly(op ast.Statement) bool {
	switch n := op.(type) {
	case *ast.SelectStatement:
		return n != nil && len(n.From) == 0 && n.TableName == "" && len(n.Joins) == 0
	case *ast.SetOperation:
		return n != nil && astLiteralOnly(n.Right)
	}
	return false
}

// checkUnionOperand dispatches one set-operation operand for checkUnionInjection.
// leftLiteral is set when the operand to its left selects no table.
func (s *Scanner) checkUnionOperand(operand ast.Statement, inUnionRight, leftLiteral bool, at models.Location, result *ScanResult) {
	switch op := operand.(type) {
	case *ast.SetOperation:
		s.checkUnionInjection(op, inUnionRight, at, result)
	case *ast.SelectStatement:
		if inUnionRight {
			s.checkUnionSelect(op, leftLiteral, at, result)
		}
	case *ast.PipeQuery:
		if op == nil || !inUnionRight {
			return
		}
		if q, ok := op.Query.(ast.Statement); ok {
			s.checkUnionOperand(q, true, leftLiteral, at, result)
		}
		// FROM t |> ... |> SELECT a: the columns are those of the last SELECT.
		sel := ast.SelectStatement{From: op.From, Joins: op.Joins, Pos: op.Pos}
		if len(op.From) > 0 {
			sel.TableName = op.From[0].Name
		}
		for i := range op.Operators {
			if op.Operators[i].Kind == ast.PipeSelect {
				sel.Columns = op.Operators[i].Expressions
			}
		}
		if len(sel.From) > 0 || len(sel.Columns) > 0 {
			s.checkUnionSelect(&sel, leftLiteral, at, result)
		}
	}
}

// checkUnionSelect checks a single SELECT used as a UNION operand for an
// injection fingerprint: NULL padding, a system catalog, server metadata,
// credential columns or a numeric column-count probe (not after a SELECT that
// reads no table, which is a row constructor). A SELECT of ordinary
// tables is not a finding.
func (s *Scanner) checkUnionSelect(rightSelect *ast.SelectStatement, leftLiteral bool, at models.Location, result *ScanResult) {
	if rightSelect.Pos.Line > 0 {
		at = rightSelect.Pos
	}
	nullCount, numCount := 0, 0
	meta, sensitive := "", ""
	for _, col := range rightSelect.Columns {
		if alias, ok := col.(*ast.AliasedExpression); ok && alias != nil {
			col = alias.Expr
		}
		switch c := unwrapParens(col).(type) {
		case *ast.LiteralValue:
			if c == nil {
				continue
			}
			switch t := c.Type; {
			case equalFoldLower(t, "null"):
				nullCount++
			case equalFoldLower(t, "int"), equalFoldLower(t, "integer"), equalFoldLower(t, "float"), equalFoldLower(t, "number"):
				numCount++
			}
		case *ast.Identifier:
			if c == nil {
				continue
			}
			switch {
			case strings.EqualFold(c.Name, "NULL"):
				nullCount++
			case isMetaColumn(c.Name):
				meta = c.Name
			default:
				if sensitive == "" && sensitiveColumnSet.has(c.Name) {
					sensitive = c.Name
				}
			}
		case *ast.FunctionCall:
			if c != nil && isMetaWord(c.Name, true) {
				meta = c.Name
			}
		case *ast.SystemVariable:
			if c != nil {
				meta = "@@" + c.Name
			}
		}
	}

	// Multiple NULLs in UNION SELECT is suspicious
	if nullCount >= 2 {
		s.add(result, Finding{
			Severity:    SeverityHigh,
			Pattern:     PatternUnionBased,
			Description: "UNION SELECT with multiple NULL columns detected",
			Risk:        "Data extraction via UNION-based injection",
			Suggestion:  "Verify UNION is intentional and inputs are sanitized",
		}, at)
	}
	if numCount >= 2 && numCount == len(rightSelect.Columns) && !leftLiteral {
		s.add(result, Finding{
			Severity:    SeverityHigh,
			Pattern:     PatternUnionBased,
			Description: "UNION SELECT of numeric literals (column-count probe) detected",
			Risk:        "Data extraction via UNION-based injection",
			Suggestion:  "Verify UNION is intentional and inputs are sanitized",
		}, at)
	}
	if meta != "" {
		s.add(result, Finding{
			Severity:    SeverityCritical,
			Pattern:     PatternUnionBased,
			Description: "UNION SELECT reading server metadata detected: " + meta,
			Risk:        "Database fingerprinting via UNION-based injection",
			Suggestion:  "Block server metadata access from user queries",
		}, at)
	}
	if sensitive != "" {
		s.add(result, Finding{
			Severity:    SeverityHigh,
			Pattern:     PatternUnionBased,
			Description: "UNION SELECT of a credential column detected: " + sensitive,
			Risk:        "Data extraction via UNION-based injection",
			Suggestion:  "Verify UNION is intentional and inputs are sanitized",
		}, at)
	}

	// Check for system table access using precise matching
	if rightSelect.TableName != "" {
		if s.isSystemTable(rightSelect.TableName) {
			s.add(result, Finding{
				Severity:    SeverityCritical,
				Pattern:     PatternUnionBased,
				Description: "UNION SELECT accessing system tables detected",
				Risk:        "Database schema enumeration, privilege escalation",
				Suggestion:  "Block access to system tables from user queries",
			}, at)
		}
	}
}

// foldSet reports whether lookupFold finds a word in m, for the word sets
// consulted for every column of a UNION operand and every table it reads.
// Most words are not in the set; a key-length mask and a filter on the first
// two bytes reject them without hashing. Both tests are exact only where
// folding cannot change them: the length test for ASCII words, the byte-pair
// test when the first two bytes are ASCII (folding lower-cases them in place).
type foldSet struct {
	m     map[string]bool
	lens  uint64      // bit min(len(key), 63) for every key
	pairs [256]uint64 // bit key[1]&63 of pairs[key[0]], for keys of 2+ bytes
	short bool        // some key is shorter than 2 bytes
}

func newFoldSet(m map[string]bool) *foldSet {
	f := &foldSet{m: m}
	for k := range m {
		f.lens |= 1 << min(len(k), 63)
		if len(k) < 2 {
			f.short = true
			continue
		}
		f.pairs[k[0]] |= 1 << (k[1] & 63)
	}
	return f
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func (f *foldSet) has(w string) bool {
	if !f.short && len(w) >= 2 && w[0] < 0x80 && w[1] < 0x80 &&
		f.pairs[lowerASCII(w[0])]&(1<<(lowerASCII(w[1])&63)) == 0 {
		return false
	}
	if f.lens&(1<<min(len(w), 63)) == 0 && isASCII(w) {
		return false
	}
	ok, _ := lookupFold(f.m, w)
	return ok
}

var (
	metaNameSet        = newFoldSet(metaNames)
	sensitiveColumnSet = newFoldSet(sensitiveColumns)
	catalogWordSet     = newFoldSet(catalogWords)
)

// isMetaColumn reports isMetaWord(w, false).
func isMetaColumn(w string) bool {
	if len(w) > 2 && w[0] == '@' && w[1] == '@' {
		return true
	}
	return metaNameSet.has(w)
}

// isSystemTable checks if a table name refers to a system table using precise matching.
// Uses prefix matching and exact name matching to avoid false positives.
func (s *Scanner) isSystemTable(tableName string) bool {
	tableLower := strings.ToLower(tableName)

	// Check exact matches first
	if slices.Contains(systemTableNames, tableLower) {
		return true
	}

	// Check prefix matches (e.g., "information_schema.tables", "pg_class")
	for _, prefix := range systemTablePrefixes {
		if strings.HasPrefix(tableLower, prefix) {
			return true
		}
	}

	// catalogName(tableLower) != "", with the cheaper set test.
	if len(tableLower) > 2 && tableLower[0] == 'v' && tableLower[1] == '$' {
		return true // Oracle dynamic performance views
	}
	return catalogWordSet.has(tableLower)
}

// timeBasedFuncNames lists time-based blind injection functions (upper case).
// Read-only after package init; safe for concurrent use.
var timeBasedFuncNames = map[string]bool{
	"SLEEP":     true,
	"PG_SLEEP":  true,
	"BENCHMARK": true,
	"WAITFOR":   true,
}

// dangerousFuncNames maps out-of-band / dangerous functions (upper case) to their
// risk. Read-only after package init; safe for concurrent use.
var dangerousFuncNames = map[string]string{
	"LOAD_FILE":     "File system access",
	"LOAD DATA":     "File system access",
	"XP_CMDSHELL":   "Command execution",
	"SP_OACREATE":   "OLE automation",
	"UTL_HTTP":      "Network access",
	"DBMS_LDAP":     "LDAP access",
	"EXEC":          "Dynamic SQL execution",
	"SP_EXECUTESQL": "Dynamic SQL execution",
}

// outOfBandTableFuncNames maps ClickHouse table functions (upper case) that
// read from or write to files, URLs, object stores, other database servers or
// external programs to their risk. They are only matched on table-function
// references in FROM/JOIN, not on ordinary function calls, to avoid flagging
// unrelated scalar functions that share a name. Read-only after package init;
// safe for concurrent use.
var outOfBandTableFuncNames = map[string]string{
	"URL":              "Network access",
	"URLCLUSTER":       "Network access",
	"FILE":             "File system access",
	"FILECLUSTER":      "File system access",
	"REMOTE":           "Remote server access",
	"REMOTESECURE":     "Remote server access",
	"S3":               "Object storage access",
	"S3CLUSTER":        "Object storage access",
	"GCS":              "Object storage access",
	"AZUREBLOBSTORAGE": "Object storage access",
	"HDFS":             "Remote file system access",
	"HDFSCLUSTER":      "Remote file system access",
	"JDBC":             "Remote database access",
	"ODBC":             "Remote database access",
	"MYSQL":            "Remote database access",
	"POSTGRESQL":       "Remote database access",
	"MONGODB":          "Remote database access",
	"REDIS":            "Remote database access",
	"SQLITE":           "File system access",
	"EXECUTABLE":       "Command execution",
}

// scanFunctionCall checks only this call name; Inspect visits its children.
func (s *Scanner) scanFunctionCall(fn *ast.FunctionCall, at models.Location, result *ScanResult) {
	if fn == nil {
		return
	}
	if fn.Pos.Line > 0 {
		at = fn.Pos
	}

	funcName := strings.ToUpper(fn.Name)
	// A schema- or package-qualified call (pg_catalog.pg_sleep(5),
	// DBMS_LOCK.SLEEP(5), UTL_HTTP.REQUEST(...)) is matched on its last part,
	// and on its qualifiers for the package-level dangerous names.
	baseName, qualifiers := funcName, ""
	if q, b, ok := strings.CutLast(funcName, "."); ok {
		baseName, qualifiers = b, q
	}

	if timeBasedFuncNames[baseName] {
		s.add(result, Finding{
			Severity:    SeverityHigh,
			Pattern:     PatternTimeBased,
			Description: "Time-based blind injection function detected: " + fn.Name,
			Risk:        "Time-based blind SQL injection, DoS",
			Suggestion:  "Block or restrict time delay functions",
		}, at)
	}

	risk, found := dangerousFuncNames[baseName]
	for q := qualifiers; !found && q != ""; {
		part := q
		if i := strings.IndexByte(q, '.'); i >= 0 {
			part, q = q[:i], q[i+1:]
		} else {
			q = ""
		}
		risk, found = dangerousFuncNames[part]
	}
	if found {
		s.add(result, Finding{
			Severity:    SeverityCritical,
			Pattern:     PatternOutOfBand,
			Description: "Dangerous function detected: " + fn.Name,
			Risk:        risk,
			Suggestion:  "Block dangerous functions or use allowlist",
		}, at)
	}

	if rule, ok := funcRuleFor(fn.Name); ok && (!rule.errBased || astArgsEmbedSubquery(fn.Arguments, true)) {
		s.add(result, Finding{
			Severity:    rule.severity,
			Pattern:     rule.pattern,
			Description: "Dangerous function detected: " + fn.Name,
			Risk:        rule.risk,
			Suggestion:  "Block dangerous functions or use an allowlist",
		}, at)
	}
}

// astArgsEmbedSubquery reports whether any argument holds a subquery or, with
// concat, builds a string with CONCAT, CHAR, CHR or ||.
func astArgsEmbedSubquery(args []ast.Expression, concat bool) bool {
	found := false
	for _, a := range args {
		ast.Inspect(a, func(n ast.Node) bool {
			switch e := n.(type) {
			case *ast.SubqueryExpression:
				found = true
			case *ast.FunctionCall:
				if concat {
					switch strings.ToLower(e.Name) {
					case "concat", "concat_ws", "char", "chr", "group_concat":
						found = true
					}
				}
			case *ast.BinaryExpression:
				if concat && e.Operator == "||" && !e.PipesOr {
					found = true
				}
			}
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

// scanBlindComparison flags ASCII(SUBSTRING((SELECT ...), 1, 1)) > 64: one
// character of a subquery result tested in a comparison.
func (s *Scanner) scanBlindComparison(expr *ast.BinaryExpression, at models.Location, result *ScanResult) {
	if expr == nil {
		return
	}
	// Most comparisons have no function-call operand; test that before the
	// operator lookup.
	lf, _ := unwrapParens(expr.Left).(*ast.FunctionCall)
	rf, _ := unwrapParens(expr.Right).(*ast.FunctionCall)
	if lf == nil && rf == nil || !comparisonOps[expr.Operator] {
		return
	}
	for _, fn := range [2]*ast.FunctionCall{lf, rf} {
		if fn == nil {
			continue
		}
		if outer, _ := lookupFold(blindOuter, fn.Name); outer && astArgsEmbedSubquery(fn.Arguments, false) {
			s.add(result, Finding{
				Severity:    SeverityHigh,
				Pattern:     PatternBooleanBased,
				Description: "Blind extraction: a character of a subquery result is compared (" + fn.Name + ")",
				Risk:        "Boolean-based blind SQL injection reads data one character at a time",
				Suggestion:  "Use parameterized queries and review the subquery",
			}, exprPos(fn, at))
			return
		}
	}
}

// scanStacked reports the first statement after the first one that changes
// data, schema, privileges or the server (astStatementCritical). Other
// follow-on statements (a second SELECT, DDL, SET) are an ordinary script and
// are not reported, as on origin/main.
func (s *Scanner) scanStacked(tree *ast.AST, result *ScanResult) {
	critical := -1
	for i := 1; i < len(tree.Statements) && critical < 0; i++ {
		if astStatementCritical(tree.Statements[i]) {
			critical = i
		}
	}
	if critical < 0 {
		return
	}
	var pos models.Location
	if len(tree.StatementStarts) == len(tree.Statements) {
		pos = tree.StatementStarts[critical]
	}
	s.add(result, Finding{
		Severity:    SeverityCritical,
		Pattern:     PatternStackedQuery,
		Description: "Stacked statement detected: ; " + ast.StatementKind(tree.Statements[critical]),
		Risk:        "Stacked query injection: an additional statement follows the first",
		Suggestion:  "Block semicolons in user input or use parameterized queries",
	}, pos)
}

// astStatementCritical classifies a stacked statement by its leading kind:
// statements that change data, schema, privileges or the server, or that reach
// files, networks and programs.
func astStatementCritical(stmt ast.Statement) bool {
	kind := ast.StatementKind(stmt)
	if kind == "" {
		return false
	}
	words := strings.Fields(kind)
	if ok, _ := lookupFold(criticalVerbs, words[0]); ok {
		return true
	}
	if len(words) > 1 && strings.EqualFold(words[0], "SET") {
		return strings.EqualFold(words[1], "role") || strings.EqualFold(words[1], "session")
	}
	if len(words) > 1 && strings.EqualFold(words[0], "CREATE") {
		ok, _ := lookupFold(criticalCreate, words[1])
		return ok
	}
	return false
}
