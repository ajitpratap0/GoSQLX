// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package scan checks simple database/sql scans in a single Go source file.
package scan

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

// Finding identifies a Scan and its query by physical source lines.
// Ordinal is one-based, or zero for a call-wide finding.
type Finding struct {
	Line      int    `json:"line"`
	QueryLine int    `json:"query_line"`
	Ordinal   int    `json:"ordinal"`
	Code      string `json:"code"`
	Message   string `json:"message"`
}

// Supply type identities and the signature of sql.Open. Never load packages or run build tools.
type imports struct{ sql *types.Package }

func (i imports) Import(path string) (*types.Package, error) {
	if path != "database/sql" {
		return nil, errors.New("unavailable import")
	}
	return i.sql, nil
}

func sqlTypes() imports {
	p := types.NewPackage("database/sql", "sql")
	for _, name := range strings.Fields("DB Conn Tx NullString NullBool NullByte NullInt16 NullInt32 NullInt64 NullFloat64 NullTime") {
		obj := types.NewTypeName(token.NoPos, p, name, nil)
		types.NewNamed(obj, types.NewStruct(nil, nil), nil)
		p.Scope().Insert(obj)
	}
	str := types.Typ[types.String]
	db := types.NewPointer(p.Scope().Lookup("DB").Type())
	params := types.NewTuple(types.NewParam(token.NoPos, p, "driverName", str), types.NewParam(token.NoPos, p, "dataSourceName", str))
	results := types.NewTuple(types.NewParam(token.NoPos, p, "", db), types.NewParam(token.NoPos, p, "", types.Universe.Lookup("error").Type()))
	sig := types.NewSignatureType(nil, nil, nil, params, results, false)
	p.Scope().Insert(types.NewFunc(token.NoPos, p, "Open", sig))
	p.MarkComplete()
	return imports{p}
}

type query struct {
	call     *ast.CallExpr
	function ast.Node
	changed  bool
	single   bool
}

func enclosing(stack []ast.Node) ast.Node {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i].(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return stack[i]
		}
	}
	return nil
}

func selector(call *ast.CallExpr) *ast.SelectorExpr {
	s, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return s
}

func sqlName(t types.Type) string {
	n, ok := types.Unalias(t).(*types.Named)
	if ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "database/sql" {
		return n.Obj().Name()
	}
	return ""
}

// Check examines constant queries on known database/sql handles. Unrelated
// calls are ignored. Unsupported parts of recognized scans yield incomplete.
// A source file is limited to 1 MiB. Queries over 64 KiB or beyond a total
// of 1 MiB of distinct SQL per file are reported as incomplete.
// The caller retains ownership of cat and must keep it read-only during Check.
func Check(filename string, src []byte, cat *schema.Catalog) ([]Finding, error) {
	if len(src) > 1<<20 {
		return nil, errors.New("scan: Go source exceeds 1 MiB")
	}
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
		Defs:  map[*ast.Ident]types.Object{},
	}
	// Missing methods, imports and declarations from other files are expected.
	// Use only positive binding and constant evidence from partial type checking.
	cfg := types.Config{Importer: sqlTypes(), Error: func(error) {}}
	if _, err := cfg.Check("review", fs, []*ast.File{file}, info); err != nil {
		if _, ok := err.(types.Error); !ok {
			return nil, err
		}
	}

	rows := rowBindings(file, info)
	withinLimit := sqlBound(file, info)
	projections := make(map[string][]column)
	remaining := 1 << 20
	var findings []Finding
	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		scan, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		s := selector(scan)
		if s == nil || s.Sel.Name != "Scan" {
			return true
		}
		q, index, found := match(s, stack, rows, info)
		if !found {
			return true
		}
		line, ql := fs.PositionFor(s.Sel.Pos(), false).Line, fs.PositionFor(selector(q.call).Sel.Pos(), false).Line
		add := func(i int, code, msg string) { findings = append(findings, Finding{line, ql, i, code, msg}) }
		if q.changed || uncertainArgs(scan) || len(q.call.Args) <= index {
			add(0, "incomplete", "Scan arguments or query binding are uncertain")
			return true
		}
		v := info.Types[q.call.Args[index]].Value
		if v == nil || v.Kind() != constant.String {
			add(0, "incomplete", "SQL is not a known string constant")
			return true
		}
		if !withinLimit(q.call.Args[index]) {
			add(0, "incomplete", "SQL constant is too large or complex")
			return true
		}
		sql := constant.StringVal(v)
		columns, seen := projections[sql]
		if !seen {
			if len(sql) > remaining {
				add(0, "incomplete", "SQL exceeds the scan size limit")
				return true
			}
			remaining -= len(sql)
			columns = project(sql, cat)
			projections[sql] = columns
		}
		switch {
		case len(columns) == 0:
			add(0, "incomplete", "Cannot resolve a simple SELECT")
		case len(columns) != len(scan.Args):
			add(0, "arity", fmt.Sprintf("%d columns for %d destinations", len(columns), len(scan.Args)))
		default:
			start := len(findings)
			for i, arg := range scan.Args {
				checkDest(info.TypeOf(arg), columns[i], i+1, add)
			}
			for _, finding := range findings[start:] {
				if finding.Code != "nullable" {
					return true
				}
			}
			checkOrder(scan.Args, columns, info, add)
		}
		return true
	})
	return findings, nil
}

// Associate fresh local declarations with their original call. Any possible
// write, even in a closure or later loop iteration, invalidates the binding.
func rowBindings(file *ast.File, info *types.Info) map[types.Object]*query {
	rows := map[types.Object]*query{}
	bind := func(lhs ast.Expr, count int, rhs []ast.Expr, stack []ast.Node) {
		if count > 2 || len(rhs) != 1 {
			return
		}
		id, ok := lhs.(*ast.Ident)
		call, isCall := ast.Unparen(rhs[0]).(*ast.CallExpr)
		if !ok || !isCall || info.Defs[id] == nil {
			return
		}
		if fn := enclosing(stack); fn != nil {
			rows[info.Defs[id]] = &query{call: call, function: fn, single: count == 1}
		}
	}
	invalidate := func(e ast.Expr) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			if q := rows[info.Uses[id]]; q != nil {
				q.changed = true
			}
		}
	}
	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				invalidate(lhs)
			}
			if x.Tok == token.DEFINE && len(x.Lhs) > 0 {
				bind(x.Lhs[0], len(x.Lhs), x.Rhs, stack)
			}
		case *ast.ValueSpec:
			if len(x.Names) > 0 {
				bind(x.Names[0], len(x.Names), x.Values, stack)
			}
		case *ast.RangeStmt:
			invalidate(x.Key)
			invalidate(x.Value)
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				invalidate(x.X)
			}
		}
		return true
	})

	return rows
}

// match returns the query and the position of its SQL argument.
func match(s *ast.SelectorExpr, stack []ast.Node, rows map[types.Object]*query, info *types.Info) (query, int, bool) {
	var q query
	method := "QueryRow"
	switch recv := ast.Unparen(s.X).(type) {
	case *ast.CallExpr:
		q.call = recv
	case *ast.Ident:
		binding := rows[info.Uses[recv]]
		if binding == nil || binding.function != enclosing(stack) {
			return query{}, 0, false
		}
		q = *binding
		if !q.single {
			method = "Query"
		}
	default:
		return query{}, 0, false
	}
	sel := selector(q.call)
	if sel == nil {
		return query{}, 0, false
	}
	index := 0
	if sel.Sel.Name == method+"Context" {
		index = 1
	} else if sel.Sel.Name != method {
		return query{}, 0, false
	}
	tv := info.Types[sel.X]
	if !tv.IsValue() {
		return query{}, 0, false
	}
	t := tv.Type
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	switch sqlName(t) {
	case "Conn":
		if index == 0 {
			return query{}, 0, false
		}
	case "DB", "Tx":
	default:
		return query{}, 0, false
	}
	return q, index, true
}

// A single function call can supply multiple arguments.
func uncertainArgs(scan *ast.CallExpr) bool {
	if len(scan.Args) == 1 {
		if _, ok := ast.Unparen(scan.Args[0]).(*ast.CallExpr); ok {
			return true
		}
	}
	return scan.Ellipsis.IsValid()
}
