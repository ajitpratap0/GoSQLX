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
	"reflect"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
)

// RetargetOperators rewrites stmt in place for a target dialect. An empty
// source uses expression metadata when the original dialect is unknown.
// It rewrites operators and literals whose meaning or existence depends on
// the dialect, or fails when the target has no
// equivalent; none of them is ever emitted unchanged where it would mean
// something else or not parse:
//
//   - ^ is exponentiation in PostgreSQL (and the generic dialect) and
//     bitwise XOR in MySQL and MariaDB (binding tighter than *) and SQL
//     Server (at the + - level). Exponentiation becomes POWER(a, b) outside
//     PostgreSQL. XOR keeps ^ within its family, becomes ^ with explicit
//     parentheses between the MySQL family and SQL Server, # in PostgreSQL,
//     BITXOR() in Snowflake and bitXor() in ClickHouse, and is refused
//     elsewhere.
//   - The PostgreSQL prefix operators @, |/ and ||/ become ABS(), SQRT() and
//     CBRT() (where it exists); the factorial operators are refused. ~ becomes
//     BITNOT()/bitNot() in Snowflake/ClickHouse and is refused in Oracle.
//   - PostgreSQL # (XOR), the bitwise and shift operators, || concatenation,
//     PostgreSQL-only operators, lambdas and JSON -> / ->> follow
//     binaryTargetForm: a lambda is refused in dialects without lambdas and
//     JSON -> / ->> in ClickHouse and Snowflake.
//   - SQL Server money literals ($5.00, $5) and Snowflake object constants
//     ({'a': 1}) are refused in other dialects.
//   - PostgreSQL U& escaped literals and identifiers are refused outside
//     PostgreSQL because their source spelling cannot be copied safely.
//   - Modulo takes the target's spelling: % and the MOD operator become
//     MOD(x, n) in Oracle and BigQuery, the MOD operator becomes % outside
//     MySQL, MariaDB and ClickHouse, MOD(x, n) becomes x % n in SQL
//     Server, and ClickHouse modulo(x, n) becomes either (rewriteModulo,
//     rewriteModuloCall). SQLite's integer conversion of % operands and
//     Oracle's MOD(x, 0) = x are written out for the other targets. These
//     need a named source ("generic" included): with an empty source (the
//     formatter's dialect pass) modulo is kept.
//
// pkg/transpiler skips this pass when the source contains none of the
// spellings its scanSource keys on (^ | & # ~ @ ? ! { $, <<, >>, -> and a few
// conservative pairs), nor a modulo its retargetsModulo keys on. U& is
// caught by '&'. A construct whose source spelling avoids all of them must
// be added there too; TestOpsPrefilterRequiredConstructs and
// TestTranspileDifferential in pkg/transpiler enforce this. Add any new
// operator to the differential generator vocabulary (vbin, vun, vatoms).
func RetargetOperators(stmt Statement, from, to string) error {
	if (from != "" && from == to) || stmt == nil {
		return nil
	}
	sc, ok := retargetScratchPool.Get().(*retargetScratch)
	if !ok || sc == nil {
		sc = &retargetScratch{seen: make(map[uintptr]struct{}), stack: make([]operatorWalkFrame, 0, 16)}
	}
	// A walk that panics leaves frames in the backing array that sc.stack no
	// longer covers, so only scratch from a completed walk is reused.
	completed := false
	defer func() {
		if completed && sc.reset() {
			retargetScratchPool.Put(sc)
		}
	}()
	r := operatorRetargeter{from: normalDialect(from), to: normalDialect(to), sourceKnown: from != "", seen: sc.seen}
	sc.stack = r.walk(reflect.ValueOf(stmt), false, sc.stack[:0])
	completed = true
	return r.err
}

type retargetScratch struct {
	seen  map[uintptr]struct{}
	stack []operatorWalkFrame
}

// reset drops AST references before reuse. Oversized scratch is discarded
// rather than retaining a huge chain in the pool.
func (sc *retargetScratch) reset() bool {
	if len(sc.seen) > 4096 || cap(sc.stack) > 4096 {
		return false
	}
	clear(sc.seen)
	// walk zeroes each frame it pops, so only frames still on the stack (an
	// early return on error) hold reflect.Values into the AST.
	clear(sc.stack)
	sc.stack = sc.stack[:0]
	return true
}

var retargetScratchPool = sync.Pool{New: func() any {
	return &retargetScratch{seen: map[uintptr]struct{}{}, stack: make([]operatorWalkFrame, 0, 16)}
}}

// normalDialect maps the generic dialect to "" and lower-cases the name.
func normalDialect(d string) string {
	s := strings.ToLower(d)
	if s == "generic" {
		return ""
	}
	return s
}

type operatorRetargeter struct {
	from, to string
	// sourceKnown is set when the caller named the source dialect (the
	// transpiler; "generic" included), not for the formatter's dialect pass,
	// which passes "". Modulo rewrites need it: they translate between
	// engines, and a renderer must not change MOD or % depending on whether
	// another construct of the statement started the pass.
	sourceKnown bool
	seen        map[uintptr]struct{}
	// concats holds the CONCAT() calls made for || so an enclosing ||
	// splices their arguments instead of nesting calls.
	concats map[*FunctionCall]struct{}
	// consumedConcats prevents reuse of a shared child backing array twice.
	consumedConcats map[*FunctionCall]struct{}
	err             error
}

var (
	binaryExprType = reflect.TypeFor[BinaryExpression]()
	unaryExprType  = reflect.TypeFor[UnaryExpression]()
	funcCallType   = reflect.TypeFor[FunctionCall]()
	parenExprType  = reflect.TypeFor[ParenthesizedExpression]()
)

// maxRetargetNesting bounds wrappers introduced by rewriting. The formatter
// renders function arguments and explicit parentheses recursively, even though
// it can render a long binary chain iteratively.
const maxRetargetNesting = 512

type operatorWalkFrame struct {
	value      reflect.Value
	plan       *reflplan.Plan
	slot       reflect.Value
	inOperator bool
	nesting    int
	entered    bool
	index      int
	iter       *reflect.MapIter
	mapValue   reflect.Value
	mapKey     reflect.Value
}

// walk visits exported fields in their original order using heap frames. Each
// settable expression slot is rewritten after its children; map copies are
// written back only after their complete subtree has been rewritten. Fields,
// elements and map values whose static type cannot hold an interface (see
// reflplan) are skipped: they hold no expression slot to rewrite. Pruning
// interface-free pointers also removes them from address-only seen sets; this
// can only visit more, never fewer, so output differs from an unpruned walk
// only if a pruned value aliased the address of a rewrite-bearing node, which
// the parser does not produce. stack is reused scratch (nil is fine); the
// returned slice is the stack for the next call.
func (r *operatorRetargeter) walk(v reflect.Value, inOperator bool, stack []operatorWalkFrame) []operatorWalkFrame {
	stack = append(stack, operatorWalkFrame{value: v, plan: reflplan.Of(v.Type()), inOperator: inOperator})
	for len(stack) > 0 && r.err == nil {
		f := &stack[len(stack)-1]
		if !f.entered {
			f.entered = true
			for f.value.Kind() == reflect.Pointer || f.value.Kind() == reflect.Interface {
				if f.value.IsNil() {
					f.value = reflect.Value{}
					break
				}
				if f.value.Kind() == reflect.Pointer {
					ptr := f.value.Pointer()
					if _, ok := r.seen[ptr]; ok {
						f.value = reflect.Value{}
						break
					}
					r.seen[ptr] = struct{}{}
					f.value = f.value.Elem()
					f.plan = f.plan.Elem
				} else {
					f.value = f.value.Elem()
					f.plan = reflplan.Of(f.value.Type())
				}
			}
			if f.value.Kind() == reflect.Struct && r.nestsOutput(f.value) {
				f.nesting++
				if f.nesting > maxRetargetNesting {
					r.err = fmt.Errorf("expression nesting too deep to transpile")
					return stack
				}
			}
		}
		var child reflect.Value
		var childPlan *reflplan.Plan
		operands := false
		switch f.value.Kind() {
		case reflect.Struct:
			if f.index < len(f.plan.Fields) {
				t := f.plan.Type
				operands = t == binaryExprType || t == unaryExprType
				fp := f.plan.Fields[f.index]
				f.index++
				child, childPlan = f.value.Field(fp.Index), fp.Plan
			}
		case reflect.Slice, reflect.Array:
			if f.plan.Elem.Reach && f.index < f.value.Len() {
				child, childPlan = f.value.Index(f.index), f.plan.Elem
				f.index++
			}
		case reflect.Map:
			if f.plan.Elem.Reach {
				if f.iter == nil {
					f.iter = f.value.MapRange()
				}
				if f.iter.Next() {
					child = reflect.New(f.value.Type().Elem()).Elem()
					child.Set(f.iter.Value())
					frame := operatorWalkFrame{value: child, plan: f.plan.Elem, slot: child, nesting: f.nesting, mapValue: f.value, mapKey: f.iter.Key()}
					stack = append(stack, frame)
					continue
				}
			}
		}
		if child.IsValid() {
			stack = append(stack, operatorWalkFrame{value: child, plan: childPlan, slot: child, inOperator: operands, nesting: f.nesting})
			continue
		}
		r.slot(f.slot, f.inOperator)
		if r.err == nil && f.mapValue.IsValid() {
			f.mapValue.SetMapIndex(f.mapKey, f.slot)
		}
		stack[len(stack)-1] = operatorWalkFrame{}
		stack = stack[:len(stack)-1]
	}
	return stack
}

// nestsOutput identifies expression boundaries rendered recursively. Ordinary
// binary chains and flattened CONCAT chains do not consume this depth budget.
func (r *operatorRetargeter) nestsOutput(v reflect.Value) bool {
	// Most visited structs are not expressions; skip the interface conversion.
	switch v.Type() {
	case funcCallType, parenExprType, unaryExprType, binaryExprType:
	default:
		return false
	}
	if !v.CanAddr() || !v.Addr().CanInterface() {
		return false
	}
	switch x := v.Addr().Interface().(type) {
	case *FunctionCall, *ParenthesizedExpression:
		return true
	case *UnaryExpression:
		return true
	case *BinaryExpression:
		if x.CustomOp != nil || x.Not {
			return false
		}
		if r.moduloToFunction(x) || r.sqliteModulo(x) {
			return true
		}
		if x.Operator == "^" {
			if !x.BitwiseXor {
				return r.to != "postgresql" && r.to != ""
			}
			from := r.from
			if from == "" {
				from = "mysql"
				if x.XorAtAdditive {
					from = "sqlserver"
				}
			}
			return xorFamily(from) != xorFamily(r.to)
		}
		form, _ := binaryTargetForm(x.Operator, x.PipesOr, x.Lambda, r.to)
		if form == formFunc || form == formXorOp {
			return true
		}
		return form == formKeep && retargetExpressionPrecedence(x) >= 6 &&
			(targetOperandNeedsParens(x, x.Left, false, r.to) || targetOperandNeedsParens(x, x.Right, true, r.to))
	}
	return false
}

// slot rewrites a settable expression interface after walk has visited its
// subtree. Keeping this separate also preserves repeated interface-slot rewrites
// when pointers are shared and their subtree has already been seen.
func (r *operatorRetargeter) slot(slot reflect.Value, inOperator bool) {
	if r.err != nil || slot.Kind() != reflect.Interface || slot.IsNil() || !slot.CanSet() {
		return
	}
	e, ok := slot.Interface().(Expression)
	if !ok {
		return
	}
	repl, err := r.rewrite(e, inOperator)
	if err != nil {
		r.err = err
		return
	}
	if repl != nil && reflect.TypeOf(repl).AssignableTo(slot.Type()) {
		slot.Set(reflect.ValueOf(repl))
	}
}

// rewriteConcat reuses a generated left CONCAT's argument capacity once. Each
// append preserves the child's prefix and length, and later shared uses copy,
// so flattening a left-associative chain takes linear rather than quadratic
// time without changing expressions that share the original child.
func (r *operatorRetargeter) rewriteConcat(x *BinaryExpression) Expression {
	left := x.Left
	if p, ok := left.(*ParenthesizedExpression); ok && p != nil {
		left = p.Expr
	}
	var args []Expression
	if call, ok := left.(*FunctionCall); ok && call != nil {
		if _, made := r.concats[call]; made {
			if _, used := r.consumedConcats[call]; !used {
				args = call.Arguments
				if r.consumedConcats == nil {
					r.consumedConcats = map[*FunctionCall]struct{}{}
				}
				r.consumedConcats[call] = struct{}{}
			}
		}
	}
	if args == nil {
		args = r.concatArgs(x.Left, nil)
	}
	args = r.concatArgs(x.Right, args)
	call := &FunctionCall{Name: "CONCAT", Arguments: args}
	if r.concats == nil {
		r.concats = map[*FunctionCall]struct{}{}
	}
	r.concats[call] = struct{}{}
	return call
}

// rewrite returns the replacement for e, or nil to keep it.
func (r *operatorRetargeter) rewrite(e Expression, inOperator bool) (Expression, error) {
	switch x := e.(type) {
	case *BinaryExpression:
		if x == nil || x.CustomOp != nil || x.Not {
			return nil, nil
		}
		if r.moduloToFunction(x) {
			return r.rewriteModulo(x), nil
		}
		if r.sqliteModulo(x) {
			out := *x
			out.Left, out.Right = r.integerOperand(x.Left), r.integerOperand(x.Right)
			return &out, nil
		}
		if r.moduloOperatorToPercent(x) {
			out := *x
			out.Operator = "%"
			if g := groupTargetOperands(&out, r.to); g != nil {
				return g, nil
			}
			return &out, nil
		}
		if x.Operator == "^" {
			if x.BitwiseXor {
				return r.rewriteXor(x, inOperator)
			}
			return r.rewritePower(x)
		}
		// PostgreSQL <=> is pgvector's cosine distance; MySQL, MariaDB and
		// ClickHouse read <=> as NULL-safe equality, and no other target
		// has it, so it cannot be carried over.
		if x.Operator == "<=>" && r.from == "postgresql" && r.to != "postgresql" && r.to != "" {
			return nil, fmt.Errorf("the PostgreSQL distance operator <=> has no equivalent in %s", r.target())
		}
		if form, _ := binaryTargetForm(x.Operator, x.PipesOr, x.Lambda, r.to); form == formConcat {
			return r.rewriteConcat(x), nil
		}
		if repl, handled, err := r.rewriteBitwise(x, inOperator); handled {
			return repl, err
		}
		if retargetExpressionPrecedence(x) >= 6 {
			return groupTargetOperands(x, r.to), nil
		}
	case *UnaryExpression:
		if x == nil {
			return nil, nil
		}
		return r.rewritePGPrefix(x)
	case *FunctionCall:
		if x == nil {
			return nil, nil
		}
		if repl := r.rewriteModuloCall(x, inOperator); repl != nil {
			return repl, nil
		}
		if r.from != r.to {
			return nil, r.checkEngineForm(e)
		}
	case *TypedLiteral, *IntervalExpression, *FieldAccessExpression, *StaticMemberExpression,
		*AtTimeZoneExpression, *NextValueForExpression:
		if r.from != r.to {
			return nil, r.checkEngineForm(e)
		}
	case *LiteralValue:
		if x != nil && r.from == "sqlserver" && r.to != r.from && isMoneyLiteral(x) {
			return nil, fmt.Errorf("the SQL Server money literal %v has no equivalent in %s", x.Value, r.target())
		}
	case *UnicodeEscapeExpression:
		if x != nil && r.to != "postgresql" && (r.from == "" || r.from != r.to) {
			return nil, fmt.Errorf("the PostgreSQL Unicode escape syntax U& has no equivalent in %s", r.target())
		}
	case *ODBCEscape:
		if x != nil && r.to != "mysql" && r.to != "mariadb" {
			return nil, fmt.Errorf("the ODBC escape sequence {%s ...} has no equivalent in %s", x.Kind, r.target())
		}
	case *ObjectLiteral:
		if x != nil && r.to != "snowflake" {
			return nil, fmt.Errorf("the Snowflake object constant {...} has no equivalent in %s", r.target())
		}
	}
	return nil, nil
}

func (r *operatorRetargeter) target() string {
	if r.to == "" {
		return "the generic dialect"
	}
	return r.to
}

// rewritePower handles ^ as exponentiation (PostgreSQL, generic).
func (r *operatorRetargeter) rewritePower(x *BinaryExpression) (Expression, error) {
	if r.to == "postgresql" {
		return groupTargetOperands(x, r.to), nil
	}
	if r.to == "" {
		return groupTargetOperands(x, r.to), nil
	}
	return &FunctionCall{Name: "POWER", Arguments: []Expression{x.Left, x.Right}}, nil
}

// Modulo spellings, checked on PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL
// Server, Oracle 23ai, ClickHouse and SQLite 3.54 and in the BigQuery
// reference: every engine but Oracle (ORA-00911) and BigQuery has %; every
// engine but SQL Server (error 195) has MOD(x, n); ClickHouse also spells %
// as modulo(x, n), in lower case only. All of them give the result the sign
// of the dividend (-7 % 3 = -1, 7 % -3 = 1, -7.5 % 2 = -1.5), so mostly only
// the spelling changes. Three cases differ in value:
//
//   - SQLite's % converts both operands to INTEGER first (-7.5 % 2 = -1.0,
//     and 7 % 0.5 is NULL); integerOperand writes that conversion for the
//     target.
//   - Oracle's MOD(x, 0) returns x, where MySQL, MariaDB and SQLite return
//     NULL and PostgreSQL, SQL Server, ClickHouse and BigQuery fail. Sent to
//     Oracle, the divisor becomes NULLIF(n, 0) (oracleModDivisor); sent from
//     Oracle, MOD becomes CASE WHEN n = 0 THEN x ELSE ... END
//     (guardOracleMod). Otherwise a zero divisor keeps each engine's
//     behaviour, as division does.
//   - ClickHouse computes Decimal % Int on the scaled integer
//     (toDecimal64(7.5, 1) % 2 = 0.1); the column type is not known here,
//     so that case cannot be translated.

// moduloToFunction reports whether x is a modulo operator (% or the MySQL,
// MariaDB and ClickHouse MOD keyword) that the target spells only as the
// function MOD(x, n): Oracle and BigQuery.
func (r *operatorRetargeter) moduloToFunction(x *BinaryExpression) bool {
	return r.sourceKnown && (r.to == "oracle" || r.to == "bigquery") && (x.Operator == "%" || x.Operator == "MOD")
}

// sqliteModulo reports whether x is a SQLite % sent to a target that keeps
// the % operator and needs SQLite's integer conversion of its operands.
func (r *operatorRetargeter) sqliteModulo(x *BinaryExpression) bool {
	return r.sourceKnown && r.from == "sqlite" && r.to != "sqlite" && x.Operator == "%"
}

// moduloOperatorToPercent reports whether x is the MySQL, MariaDB and
// ClickHouse MOD operator and the target lacks it: every other target but
// Oracle and BigQuery (moduloToFunction) spells it %, at the same precedence.
func (r *operatorRetargeter) moduloOperatorToPercent(x *BinaryExpression) bool {
	if !r.sourceKnown || x.Operator != "MOD" {
		return false
	}
	switch r.to {
	case "mysql", "mariadb", "clickhouse":
		return false
	}
	return true
}

// rewriteModulo writes x % n as MOD(x, n) for Oracle and BigQuery. Oracle
// gets the NULLIF divisor (oracleModDivisor); BigQuery's MOD fails on a zero
// divisor, as its division does, so its divisor is kept. SQLite operands get
// the integer conversion (integerOperand).
func (r *operatorRetargeter) rewriteModulo(x *BinaryExpression) Expression {
	left, right := x.Left, x.Right
	if r.from == "sqlite" {
		left, right = r.integerOperand(left), r.integerOperand(right)
	}
	if r.to == "oracle" {
		right = oracleModDivisor(right)
	}
	return &FunctionCall{Name: "MOD", Arguments: []Expression{left, right}}
}

// integerOperand writes SQLite's conversion of a % operand to INTEGER, which
// truncates toward zero, in the target's terms, checked on each engine with
// -7.9 as REAL/float and DECIMAL and with 2^53 + 1 as an integer:
//
//   - PostgreSQL (and generic): TRUNC(CAST(x AS NUMERIC)); TRUNC of an
//     integer returns double precision, which has no % operator.
//   - BigQuery: TRUNC(CAST(x AS NUMERIC)); TRUNC of INT64 returns FLOAT64,
//     which its MOD rejects.
//   - MySQL and MariaDB: TRUNCATE(x, 0).
//   - SQL Server: CAST(x AS BIGINT), which truncates (ROUND would keep a
//     float, which % rejects).
//   - ClickHouse: toInt64(x), which truncates; trunc() keeps a Decimal's
//     scale, and ClickHouse's Decimal % Int works on the scaled value.
//   - Oracle, Snowflake and Redshift: TRUNC(x), which keeps the type.
//
// An integer literal, possibly signed or parenthesized, and a nested % need
// no conversion.
func (r *operatorRetargeter) integerOperand(e Expression) Expression {
	if integralOperand(e) {
		return e
	}
	switch r.to {
	case "oracle", "snowflake", "redshift":
		return &FunctionCall{Name: "TRUNC", Arguments: []Expression{e}}
	case "mysql", "mariadb":
		return &FunctionCall{Name: "TRUNCATE", Arguments: []Expression{e, &LiteralValue{Value: "0", Type: "int"}}}
	case "sqlserver":
		return &CastExpression{Expr: e, Type: "BIGINT"}
	case "clickhouse":
		return &FunctionCall{Name: "toInt64", Arguments: []Expression{e}}
	}
	return &FunctionCall{Name: "TRUNC", Arguments: []Expression{&CastExpression{Expr: e, Type: "NUMERIC"}}}
}

// integralOperand reports whether e is an integer literal, possibly signed
// or parenthesized, or a % already converted: SQLite's % gives an integer.
func integralOperand(e Expression) bool {
	switch x := e.(type) {
	case *BinaryExpression:
		return x != nil && x.Operator == "%" && x.CustomOp == nil
	case *UnaryExpression:
		return x != nil && (x.Operator == Minus || x.Operator == Plus) && integralOperand(x.Expr)
	case *ParenthesizedExpression:
		return x != nil && integralOperand(x.Expr)
	}
	return integerLiteral(e)
}

// rewriteModuloCall returns the replacement for a modulo function call, or
// nil to keep it:
//
//   - ClickHouse modulo(x, n) from a ClickHouse source is the % operator,
//     which every other target spells as % or MOD (rewriteModulo).
//   - Oracle MOD(x, n) sent elsewhere keeps MOD(x, 0) = x (guardOracleMod).
//   - MOD(x, n) becomes x % n for SQL Server, which has no MOD function.
//   - MOD(x, n) from any other source gets the Oracle NULLIF divisor, since
//     only Oracle returns x for a zero divisor.
func (r *operatorRetargeter) rewriteModuloCall(f *FunctionCall, inOperator bool) Expression {
	if !r.sourceKnown || r.from == r.to || !plainBinaryCall(f) {
		return nil
	}
	switch {
	case f.Name == "modulo" && r.from == "clickhouse":
		op := &BinaryExpression{Left: f.Arguments[0], Operator: "%", Right: f.Arguments[1], Pos: f.Pos}
		if r.moduloToFunction(op) {
			return r.rewriteModulo(op)
		}
		return groupModuloOperands(op, r.to, inOperator)
	case !strings.EqualFold(f.Name, "MOD"):
		return nil
	case r.from == "oracle" && !zeroSafeDivisor(f.Arguments[1]):
		return r.guardOracleMod(f)
	case r.to == "sqlserver":
		return groupModuloOperands(&BinaryExpression{Left: f.Arguments[0], Operator: "%", Right: f.Arguments[1], Pos: f.Pos}, r.to, inOperator)
	case r.to == "oracle":
		if d := oracleModDivisor(f.Arguments[1]); d != f.Arguments[1] {
			return &FunctionCall{Name: f.Name, Arguments: []Expression{f.Arguments[0], d}, Pos: f.Pos}
		}
	}
	return nil
}

// guardOracleMod writes Oracle's MOD(x, n), whose divisor may be zero, as
// CASE WHEN n = 0 THEN x ELSE MOD(x, NULLIF(n, 0)) END (x % NULLIF(n, 0) for
// SQL Server). Oracle returns x for a zero divisor and NULL for a NULL one;
// the other engines return NULL or fail on zero. The NULLIF keeps the ELSE
// branch from dividing by zero where it is evaluated anyway (ClickHouse with
// constant operands). x and n appear twice, so the second copies are deep
// clones: a pooled tree must not reach a node twice.
func (r *operatorRetargeter) guardOracleMod(f *FunctionCall) Expression {
	x, n := f.Arguments[0], f.Arguments[1]
	zero := func() Expression { return &LiteralValue{Value: "0", Type: "int"} }
	dividend := cloneExpression(x)
	divisor := &FunctionCall{Name: "NULLIF", Arguments: []Expression{cloneExpression(n), zero()}}
	var mod Expression = &FunctionCall{Name: f.Name, Arguments: []Expression{dividend, divisor}, Pos: f.Pos}
	if r.to == "sqlserver" {
		mod = groupModuloOperands(&BinaryExpression{Left: dividend, Operator: "%", Right: divisor, Pos: f.Pos}, r.to, false)
	}
	var cond Expression = &BinaryExpression{Left: n, Operator: "=", Right: zero(), Pos: f.Pos}
	if g := groupTargetOperands(cond.(*BinaryExpression), r.to); g != nil {
		cond = g
	}
	return &CaseExpression{WhenClauses: []WhenClause{{Condition: cond, Result: x, Pos: f.Pos}}, ElseClause: mod, Pos: f.Pos}
}

// groupModuloOperands groups a % built from a call, whose arguments and
// result were complete expressions: MOD(a + 1, b) is (a + 1) % b, and inside
// another operator the % is parenthesized too, as groupOperator does, so
// -MOD(a, b) is -(a % b) and 2 * MOD(a, b) is 2 * (a % b).
func groupModuloOperands(x *BinaryExpression, target string, inOperator bool) Expression {
	var out Expression = x
	if g := groupTargetOperands(x, target); g != nil {
		out = g
	}
	if inOperator {
		return &ParenthesizedExpression{Expr: out, Pos: x.Pos}
	}
	return out
}

// plainBinaryCall reports whether f is an ordinary two-argument call: no
// window, filter, DISTINCT, ordering, parameters or other clauses.
func plainBinaryCall(f *FunctionCall) bool {
	return len(f.Arguments) == 2 && f.Over == nil && f.Filter == nil && !f.Distinct &&
		len(f.OrderBy) == 0 && len(f.WithinGroup) == 0 && len(f.Parameters) == 0 &&
		f.NullTreatment == "" && f.Extras == nil && f.NameQuote == 0
}

// oracleModDivisor returns the divisor of an Oracle MOD that keeps a zero
// divisor from returning the dividend: NULLIF(n, 0), unless n already
// cannot be zero (zeroSafeDivisor).
func oracleModDivisor(n Expression) Expression {
	if zeroSafeDivisor(n) {
		return n
	}
	return &FunctionCall{Name: "NULLIF", Arguments: []Expression{n, &LiteralValue{Value: "0", Type: "int"}}}
}

// zeroSafeDivisor reports whether n is a non-zero integer literal or
// already NULLIF(x, 0), so a modulo by n never divides by zero.
func zeroSafeDivisor(n Expression) bool {
	if nonZeroIntegerLiteral(n) {
		return true
	}
	if f, ok := n.(*FunctionCall); ok && f != nil && strings.EqualFold(f.Name, "NULLIF") && len(f.Arguments) == 2 {
		if z, ok := f.Arguments[1].(*LiteralValue); ok && integerLiteral(z) && !nonZeroIntegerLiteral(z) {
			return true
		}
	}
	return false
}

// integerLiteral reports whether e is a decimal integer literal.
func integerLiteral(e Expression) bool {
	lit, ok := e.(*LiteralValue)
	if !ok || lit == nil || lit.Type != "int" {
		return false
	}
	v, ok := lit.Value.(string)
	if !ok || v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// nonZeroIntegerLiteral reports whether e is a decimal integer literal other
// than zero, possibly signed or parenthesized.
func nonZeroIntegerLiteral(e Expression) bool {
	switch x := e.(type) {
	case *UnaryExpression:
		return x != nil && (x.Operator == Minus || x.Operator == Plus) && nonZeroIntegerLiteral(x.Expr)
	case *ParenthesizedExpression:
		return x != nil && nonZeroIntegerLiteral(x.Expr)
	}
	if !integerLiteral(e) {
		return false
	}
	v, _ := e.(*LiteralValue).Value.(string)
	return strings.Trim(v, "0") != ""
}

// groupTargetOperands preserves a source tree when the target gives its
// operators different precedence. Source positions remain on the copied node.
func groupTargetOperands(x *BinaryExpression, target string) Expression {
	out := *x
	changed := false
	if targetOperandNeedsParens(x, x.Left, false, target) {
		out.Left = &ParenthesizedExpression{Expr: x.Left, Pos: x.Pos}
		changed = true
	}
	if targetOperandNeedsParens(x, x.Right, true, target) {
		out.Right = &ParenthesizedExpression{Expr: x.Right, Pos: x.Pos}
		changed = true
	}
	if changed {
		return &out
	}
	return nil
}

func targetOperandNeedsParens(parent *BinaryExpression, child Expression, right bool, target string) bool {
	if child == nil {
		return false
	}
	if _, ok := child.(*ParenthesizedExpression); ok {
		return false
	}
	p, c := targetExpressionPrecedence(parent, target), targetExpressionPrecedence(child, target)
	if p != c {
		return c < p
	}
	return right
}

func targetExpressionPrecedence(e Expression, target string) int {
	binary, ok := e.(*BinaryExpression)
	if !ok || binary == nil || binary.CustomOp != nil {
		return retargetExpressionPrecedence(e) * 10
	}
	if binary.Lambda && lambdaTarget(target) {
		return 0 // looser than OR: the body is never grouped
	}
	// Elsewhere a lambda is refused (binaryTargetForm); the generic dialect
	// writes it as its -> operator, grouped as that operator.
	switch binary.Operator {
	case "->", "->>", "#>", "#>>", "@>", "<@", "#-", "?", "?|", "?&":
		switch target {
		case "", "mysql", "mariadb":
			return 110
		case "sqlite":
			return 90
		}
	case "||":
		if target == "sqlite" && !binary.PipesOr {
			return 90
		}
		if target == "" || target == "mysql" || target == "mariadb" {
			if binary.PipesOr {
				return 10
			}
			return 65
		}
	case "^", "&", "|":
		if target == "sqlserver" {
			return 70
		}
		if target == "" || target == "mysql" || target == "mariadb" {
			switch binary.Operator {
			case "|":
				return 60
			case "&":
				return 61
			}
		}
	case "<<", ">>":
		if target == "" || target == "mysql" || target == "mariadb" {
			return 62
		}
	}
	return retargetExpressionPrecedence(e) * 10
}

// lambdaTarget reports whether -> is the lambda operator in target, as the
// parser reads it (see Parser.arrowIsLambda).
func lambdaTarget(target string) bool {
	return target == "clickhouse" || target == "snowflake"
}

// rewriteXor handles ^ as bitwise XOR (MySQL, MariaDB, SQL Server).
func (r *operatorRetargeter) rewriteXor(x *BinaryExpression, inOperator bool) (Expression, error) {
	from := r.from
	if from == "" {
		from = "mysql"
		if x.XorAtAdditive {
			from = "sqlserver"
		}
	}
	if xorFamily(from) == xorFamily(r.to) {
		return groupTargetOperands(x, r.to), nil
	}
	switch r.to {
	case "mysql", "mariadb", "sqlserver":
		return groupOperator(x, "^", inOperator, r.to == "sqlserver"), nil
	case "postgresql":
		return groupOperator(x, "#", inOperator, false), nil
	case "snowflake":
		return &FunctionCall{Name: "BITXOR", Arguments: []Expression{x.Left, x.Right}}, nil
	case "clickhouse":
		return &FunctionCall{Name: "bitXor", Arguments: []Expression{x.Left, x.Right}}, nil
	}
	return nil, fmt.Errorf("the bitwise XOR operator ^ has no equivalent in %s", r.target())
}

// xorFamily groups the dialects whose ^ is XOR at the same precedence.
func xorFamily(d string) string {
	switch d {
	case "mysql", "mariadb":
		return "mysql"
	}
	return d
}

// groupOperator returns x written with op and explicit parentheses around
// binary operands and, inside another operator, around itself, so the
// grouping of the source survives the target's precedence rules.
func groupOperator(x *BinaryExpression, op string, inOperator, xorAtAdditive bool) Expression {
	out := *x
	out.Operator = op
	out.BitwiseXor = op == "^"
	out.XorAtAdditive = out.BitwiseXor && xorAtAdditive
	out.Left = parenthesizeBinary(out.Left)
	out.Right = parenthesizeBinary(out.Right)
	if inOperator {
		return &ParenthesizedExpression{Expr: &out, Pos: x.Pos}
	}
	return &out
}

func parenthesizeBinary(e Expression) Expression {
	if b, ok := e.(*BinaryExpression); ok && b != nil {
		return &ParenthesizedExpression{Expr: b, Pos: b.Pos}
	}
	return e
}

// rewritePGPrefix handles the PostgreSQL-only prefix and postfix operators.
func (r *operatorRetargeter) rewritePGPrefix(x *UnaryExpression) (Expression, error) {
	if r.to == "postgresql" {
		return nil, nil
	}
	call := func(name string) Expression {
		return &FunctionCall{Name: name, Arguments: []Expression{x.Expr}}
	}
	switch x.Operator {
	case PGAbs:
		return call("ABS"), nil
	case PGSquareRoot:
		return call("SQRT"), nil
	case PGCubeRoot:
		switch r.to {
		case "snowflake", "clickhouse":
			return call("CBRT"), nil
		}
		return nil, fmt.Errorf("the PostgreSQL cube root operator ||/ has no equivalent in %s", r.target())
	case PGBitwiseNot:
		switch r.to {
		case "snowflake":
			return call("BITNOT"), nil
		case "clickhouse":
			return call("bitNot"), nil
		case "oracle":
			return nil, fmt.Errorf("the bitwise NOT operator ~ has no equivalent in %s", r.target())
		}
	case PGPrefixFactorial:
		return nil, fmt.Errorf("the PostgreSQL factorial operator !! has no equivalent in %s", r.target())
	case PGPostfixFactorial:
		return nil, fmt.Errorf("the PostgreSQL factorial operator ! has no equivalent in %s", r.target())
	}
	return nil, nil
}

// isMoneyLiteral reports whether lit is a SQL Server money literal: $5.00,
// or $5, which the parser keeps as a placeholder.
func isMoneyLiteral(lit *LiteralValue) bool {
	if lit.Type == "money" {
		return true
	}
	v, ok := lit.Value.(string)
	if !ok || lit.Type != "placeholder" || len(v) < 2 || v[0] != '$' {
		return false
	}
	for i := 1; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}
