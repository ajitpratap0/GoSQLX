// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
)

// Bound a constant before requesting its flattened string from go/constant.
// A declaration can concatenate earlier constants many times. Memoize their
// costs and charge at least one byte per literal, even for empty strings.
func sqlBound(file *ast.File, info *types.Info) func(ast.Expr) bool {
	const limit = 64 << 10
	defs := make(map[types.Object]ast.Expr)
	for n := range ast.Preorder(file) {
		d, ok := n.(*ast.GenDecl)
		if !ok || d.Tok != token.CONST {
			continue
		}
		var values []ast.Expr
		for _, spec := range d.Specs {
			v, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if len(v.Values) != 0 {
				values = v.Values
			}
			for i, id := range v.Names {
				if i < len(values) && info.Defs[id] != nil {
					defs[info.Defs[id]] = values[i]
				}
			}
		}
	}

	costs := make(map[ast.Expr]int)
	var cost func(ast.Expr, int) int
	cost = func(expr ast.Expr, depth int) int {
		if depth > 128 || expr == nil {
			return limit + 1
		}
		expr = ast.Unparen(expr)
		if n, ok := costs[expr]; ok {
			return n
		}
		n := limit + 1
		switch e := expr.(type) {
		case *ast.BasicLit:
			if v := info.Types[e].Value; v != nil && v.Kind() == constant.String {
				n = max(1, len(constant.StringVal(v)))
			}
		case *ast.Ident:
			n = cost(defs[info.Uses[e]], depth+1)
		case *ast.BinaryExpr:
			if e.Op == token.ADD {
				n = cost(e.X, depth+1) + cost(e.Y, depth+1)
			}
		case *ast.CallExpr:
			if len(e.Args) == 1 && info.Types[e.Fun].IsType() {
				if v := info.Types[e.Args[0]].Value; v != nil && v.Kind() == constant.Int {
					n = 4 // string conversion of one rune
				} else {
					n = cost(e.Args[0], depth+1)
				}
			}
		}
		costs[expr] = min(n, limit+1)
		return costs[expr]
	}
	return func(e ast.Expr) bool { return cost(e, 0) <= limit }
}
