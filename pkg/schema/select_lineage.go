// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// LineageReport describes the explicit outputs of a single SELECT. Complete
// requires a supported query shape and successful binding of every reference.
type LineageReport struct {
	Complete    bool
	Outputs     []LineageOutput
	Diagnostics []ValidationError
}

// LineageOutput identifies a projection by its one-based ordinal. Name is its
// alias or direct column name, or empty for an unnamed expression. Inputs lists
// physical columns in first-use order, empty for constants and unresolved outputs.
type LineageOutput struct {
	Ordinal  int
	Name     string
	Resolved bool
	Inputs   []gosqlx.QualifiedName
}

// TraceSelectLineage traces physical column dependencies of a simple SELECT.
// ON and WHERE references are checked but never added to projection inputs.
// Unsupported query shapes and wildcard projections have no Outputs. For an
// explicit projection, check Resolved before using Inputs, even on a constant.
// The caller keeps tree and cat read-only during the call and retains ownership.
func TraceSelectLineage(tree *ast.AST, cat *Catalog) LineageReport {
	return traceSelectLineage(tree, cat, nil, nil)
}

// SelectDependencies separates the columns used to compute output values
// from those used to join and filter rows. JoinOn has one entry per JOIN
// in source order. Where is nil when there is no WHERE. Unsupported query
// shapes have no outputs or predicate dependencies.
type SelectDependencies struct {
	LineageReport
	JoinOn []PredicateDependency
	Where  *PredicateDependency
}

// PredicateDependency describes one ON or WHERE expression. Inputs lists
// physical columns once in first-use order. A constant resolves with no
// inputs. An unresolved predicate never exposes a partial list of inputs.
type PredicateDependency struct {
	Resolved bool
	Inputs   []gosqlx.QualifiedName
}

// TraceSelectDependencies traces the same SELECT subset as TraceSelectLineage
// and also reports predicate inputs. Complete covers the entire query. Check
// Resolved for each predicate before using its Inputs. The function borrows
// tree and cat read-only and returns independent result slices.
func TraceSelectDependencies(tree *ast.AST, cat *Catalog) SelectDependencies {
	var deps SelectDependencies
	deps.LineageReport = traceSelectLineage(tree, cat, &deps, nil)
	deps.clearUnsupported()
	return deps
}

// A later unsupported join or wildcard invalidates earlier bindings.
func (deps *SelectDependencies) clearUnsupported() {
	if len(deps.Outputs) == 0 {
		deps.JoinOn, deps.Where = nil, nil
	}
}

func traceSelectLineage(tree *ast.AST, cat *Catalog, deps *SelectDependencies, nested *nestedTrace) LineageReport {
	if cat == nil || tree == nil || len(tree.Statements) != 1 {
		return noLineage("expected a catalog and one SELECT")
	}
	s, _ := lineageQuery(tree.Statements[0]).(*ast.SelectStatement)
	if !plainLineageSelect(s) {
		return noLineage("unsupported SELECT shape")
	}
	if _, lost := tree.LostNameDelimiter(); lost {
		return noLineage("lost identifier delimiter")
	}

	// ResolveTable may search every schema, including the default.
	for _, owner := range cat.Schemas {
		if owner == nil {
			return noLineage("nil catalog schema")
		}
	}
	return traceBlock(s, cat, deps, nested)
}

func traceBlock(s *ast.SelectStatement, cat *Catalog, deps *SelectDependencies, nested *nestedTrace) LineageReport {
	if nested != nil && !nested.enter(s) {
		return noLineage("nested SELECT traversal limit or cycle")
	}
	t := lineageTrace{nested: nested, scopeCheck: scopeCheck{catalog: cat}, scope: queryScope{skipSuggestions: true}}
	// A bare name can mean an alias in one dialect and a physical column in
	// another. The alias isn't visible inside its own defining expression.
	for i, expr := range s.Columns {
		a, ok := expr.(*ast.AliasedExpression)
		if !ok || a == nil || a.Alias == "" {
			continue
		}
		if id, ok := a.Expr.(*ast.Identifier); ok && id != nil && id.Table == "" && id.Name == a.Alias {
			continue // A bare column renamed to itself cannot change the source.
		}
		if t.aliases == nil {
			t.aliases = make(map[string]int)
		}
		key := qualifierKey(a.Alias)
		if _, exists := t.aliases[key]; exists {
			t.aliases[key] = -1
		} else {
			t.aliases[key] = i + 1
		}
	}
	if len(s.From) == 1 && !t.source(&s.From[0]) {
		return LineageReport{Diagnostics: t.errs}
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		switch j.Type {
		case "INNER", "LEFT", "RIGHT", "FULL":
		default:
			return noLineage("unsupported join type")
		}
		if j.Condition == nil || j.Using != nil || j.Comma || j.CloseParens != 0 || j.Global || j.StrictnessAfter ||
			j.Hint != "" || j.Strictness != "" || j.MatchCondition != nil {
			return noLineage("expected a plain JOIN with ON")
		}
		if !t.source(&j.Right) {
			return LineageReport{Diagnostics: t.errs}
		}
		// Later sources must not satisfy a forward reference in this ON.
		inputs, ok := t.checkExpression(j.Condition, 0, "JOIN ON", deps != nil)
		if deps != nil {
			deps.JoinOn = append(deps.JoinOn, PredicateDependency{Resolved: ok, Inputs: inputs})
		}
	}
	if s.Where != nil {
		inputs, ok := t.checkExpression(s.Where, 0, "WHERE", deps != nil)
		if deps != nil {
			deps.Where = &PredicateDependency{Resolved: ok, Inputs: inputs}
		}
	}

	outputs := make([]LineageOutput, len(s.Columns))
	for i, expr := range s.Columns {
		out := &outputs[i]
		out.Ordinal = i + 1
		if a, ok := expr.(*ast.AliasedExpression); ok && a != nil && a.Alias != "" {
			out.Name, expr = strings.Clone(a.Alias), a.Expr
		}
		// Unwrap only to identify the label and arity. Visit the original
		// projection below so parentheses count toward the same depth limit.
		projection := expr
		for depth := 0; ; depth++ {
			p, ok := expr.(*ast.ParenthesizedExpression)
			if !ok || p == nil {
				break
			}
			if depth >= lineageDepth {
				return noLineage("projection nested too deeply")
			}
			expr = p.Expr
		}
		// A wildcard makes all following output positions unknowable.
		switch x := expr.(type) {
		case *ast.Identifier:
			if x != nil {
				if x.Name == "*" && !x.Quoted && !x.Quotes.Part(0) {
					return noLineage("wildcard projection")
				}
				if out.Name == "" && !isScopedPseudoColumn(x) {
					out.Name = strings.Clone(x.Name)
				}
			}
		case *ast.StarExpression:
			return noLineage("wildcard projection")
		case *ast.FieldAccessExpression:
			if x != nil && x.Field == "*" && !x.Quoted {
				return noLineage("wildcard projection")
			}
		case *ast.FunctionCall:
			if x != nil && (strings.EqualFold(x.Name, "COLUMNS") || strings.EqualFold(x.Name, "untuple")) {
				return noLineage("dynamic column list")
			}
		}
		out.Inputs, out.Resolved = t.checkExpression(projection, out.Ordinal, "", true)
	}
	// Every unresolved projection adds a diagnostic. Predicate and source
	// errors can also make a report incomplete when all outputs resolve.
	return LineageReport{Complete: len(t.errs) == 0, Outputs: outputs, Diagnostics: t.errs}
}

func noLineage(reason string) LineageReport {
	return LineageReport{Diagnostics: []ValidationError{{Severity: "warning", Message: "lineage incomplete: " + reason}}}
}

func plainLineageSelect(s *ast.SelectStatement) bool {
	return s != nil && len(s.Columns) > 0 && len(s.From) <= 1 &&
		(len(s.From) == 1 || len(s.Joins) == 0) &&
		(s.TableName == "" || len(s.From) == 1 && s.TableName == s.From[0].Name) &&
		s.With == nil && !s.Distinct && len(s.DistinctOnColumns) == 0 && s.Top == nil &&
		s.ArrayJoin == nil && s.PrewhereClause == nil && s.Sample == nil && len(s.GroupBy) == 0 &&
		s.Having == nil && s.Qualify == nil && s.StartWith == nil && s.ConnectBy == nil &&
		len(s.Windows) == 0 && len(s.OrderBy) == 0 && s.Limit == nil && s.Offset == nil &&
		s.Fetch == nil && s.For == nil && len(s.Settings) == 0 && s.Extras == nil
}

type lineageTrace struct {
	nested *nestedTrace
	scopeCheck
	scope     queryScope
	unaliased map[gosqlx.QualifiedName]bool
	aliases   map[string]int
}

func (t *lineageTrace) source(ref *ast.TableReference) bool {
	if ref.Subquery != nil && t.nested != nil {
		return t.bindDerived(ref)
	}
	// Admit only physical names and aliases. Dots within delimited names live
	// in Modifiers, so checking Modifiers != nil would reject quoted tables.
	plain := ast.TableReference{Name: ref.Name, NameQuote: ref.NameQuote, Alias: ref.Alias,
		AliasQuote: ref.AliasQuote, AliasAS: ref.AliasAS}
	plain.SetNameDots(ref.NameDots())
	_, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
	if ref.Name == "" || n > 2 || (ref.AliasAS && ref.Alias == "") || !reflect.DeepEqual(ref, &plain) {
		t.incomplete("unsupported lineage source")
		return false
	}
	t.bind(&t.scope, ref)
	src := &t.scope.sources[len(t.scope.sources)-1]
	if t.scope.names[qualifierKey(src.name)].duplicate() {
		return false // bind diagnosed the conflict.
	}
	if src.table != nil && ref.Alias == "" {
		key := gosqlx.QualifiedName{Schema: src.owner, Name: src.table.Name}
		if t.unaliased[key] {
			t.incomplete("repeated unaliased table " + ref.Name)
			return false
		}
		if t.unaliased == nil {
			t.unaliased = make(map[gosqlx.QualifiedName]bool)
		}
		t.unaliased[key] = true
	}
	return true
}

// Bound both nesting and total visits, including cyclic or shared manual ASTs.
const (
	lineageDepth  = 128
	lineageVisits = 4096
)

type lineageExpr struct {
	derived map[*Column][]gosqlx.QualifiedName
	scope   *queryScope
	aliases map[string]int
	ordinal int // zero for predicates
	collect bool
	visits  int
	seen    map[gosqlx.QualifiedName]bool
	inputs  []gosqlx.QualifiedName
}

// Projection-only callers still validate predicates without building input lists.
func (t *lineageTrace) checkExpression(expr ast.Expression, ordinal int, clause string, collect bool) ([]gosqlx.QualifiedName, bool) {
	e := lineageExpr{scope: &t.scope, aliases: t.aliases, ordinal: ordinal, collect: collect}
	if t.nested != nil {
		e.derived = t.nested.inputs
	}
	if issue := e.walk(expr, 0); issue != nil {
		if ordinal != 0 {
			issue.Message = fmt.Sprintf("output %d: %s", ordinal, issue.Message)
		} else {
			issue.Message = clause + ": " + issue.Message
		}
		t.errs = append(t.errs, *issue)
		return nil, false
	}
	return e.inputs, true
}

func (e *lineageExpr) addInput(key gosqlx.QualifiedName) {
	if e.seen == nil {
		e.seen = make(map[gosqlx.QualifiedName]bool)
	}
	if !e.seen[key] {
		e.seen[key] = true
		e.inputs = append(e.inputs, key)
	}
}

func (e *lineageExpr) walk(expr ast.Expression, depth int) *ValidationError {
	e.visits++
	if depth >= lineageDepth || e.visits > lineageVisits {
		return &ValidationError{Severity: "warning", Message: "lineage expression exceeds traversal limit"}
	}
	switch x := expr.(type) {
	case *ast.Identifier:
		if x == nil || x.Name == "" {
			break
		}
		if x.Table == "" && e.aliases != nil {
			if ordinal, exists := e.aliases[qualifierKey(x.Name)]; exists && ordinal != e.ordinal {
				return &ValidationError{Severity: "warning", Message: fmt.Sprintf("dialect-dependent output alias %q", x.Name), Suggestion: "qualify the physical column with a table name"}
			}
		}
		// The scoped binder's wildcard check uses the ANSI Quoted flag.
		// Normalize a bracket/backtick literal star on a private copy.
		if x.Name == "*" && x.Quotes.Part(0) && !x.Quoted {
			literal := *x
			literal.Quoted = true
			x = &literal
		}
		src, issue := e.scope.column(x)
		if issue != nil {
			return issue
		}
		if src == nil || src.table == nil {
			break
		}
		col, _ := src.table.GetColumn(x.Name)
		if col == nil || col.Name == "" || src.table.Name == "" {
			break
		}
		if e.collect {
			if inputs, ok := e.derived[col]; ok {
				// Charge expansion as well as syntax so repeated references to a
				// wide expression cannot multiply work through a derived chain.
				e.visits += len(inputs)
				if e.visits > lineageVisits {
					return &ValidationError{Severity: "warning", Message: "lineage expression exceeds traversal limit"}
				}
				for _, key := range inputs {
					e.addInput(key)
				}
			} else {
				e.addInput(gosqlx.QualifiedName{Schema: src.owner, Table: src.table.Name, Name: col.Name})
			}
		}
		return nil
	case *ast.LiteralValue:
		if x != nil && plainLineageLiteral(x) {
			return nil
		}
	case *ast.ParenthesizedExpression:
		if x != nil {
			return e.walk(x.Expr, depth+1)
		}
	case *ast.UnaryExpression:
		if x != nil && (x.Operator == ast.Plus || x.Operator == ast.Minus || e.ordinal == 0 && x.Operator == ast.Not) {
			return e.walk(x.Expr, depth+1)
		}
	case *ast.BinaryExpression:
		if x == nil || x.Extras != nil || x.CustomOp != nil || x.Lambda || x.BitwiseXor ||
			x.XorAtAdditive || x.PipesOr || x.AmpAnd || x.NotInline || x.PostfixNull || x.Not && x.Operator != "IS NULL" {
			break
		}
		switch x.Operator {
		case "+", "-", "*", "/", "%", "%%":
		case "=", "<>", "!=", "<", "<=", ">", ">=", "AND", "OR", "IS", "IS NOT", "IS NULL", "LIKE":
			if e.ordinal != 0 {
				return &ValidationError{Severity: "warning", Message: "unsupported comparison projection"}
			}
		default:
			return &ValidationError{Severity: "warning", Message: "unsupported lineage operator"}
		}
		if issue := e.walk(x.Left, depth+1); issue != nil {
			return issue
		}
		return e.walk(x.Right, depth+1)
	}
	return &ValidationError{Severity: "warning", Message: fmt.Sprintf("unresolved or unsupported lineage expression %T", expr)}
}

func plainLineageLiteral(x *ast.LiteralValue) bool {
	v, ok := x.Value.(string)
	switch x.Type {
	case "null":
		return x.Value == nil
	case "string":
		return ok
	case "bool":
		return strings.EqualFold(v, "true") || strings.EqualFold(v, "false")
	case "int", "float":
		return ast.IsPlainNumberText(v)
	}
	return false
}
