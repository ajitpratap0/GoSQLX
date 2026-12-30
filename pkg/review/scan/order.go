// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// Only flag a permutation of unique output names. Names are a heuristic:
// report the first displaced destination, never propose an automatic edit.
func checkOrder(args []ast.Expr, columns []column, info *types.Info, add func(int, string, string)) {
	if len(args) < 2 {
		return
	}
	key := func(name string) string {
		return strings.ToLower(strings.ReplaceAll(name, "_", ""))
	}
	positions := make(map[string]int, len(columns))
	for i, col := range columns {
		k := key(col.name)
		if k == "" || positions[k] != 0 {
			return
		}
		positions[k] = i + 1
	}
	first, expected := 0, 0
	for i, arg := range args {
		addr, ok := ast.Unparen(arg).(*ast.UnaryExpr)
		if !ok || addr.Op != token.AND {
			return
		}
		var name string
		switch x := ast.Unparen(addr.X).(type) {
		case *ast.Ident:
			name = x.Name
		case *ast.SelectorExpr:
			name = x.Sel.Name
		default:
			return
		}
		k := key(name)
		pos := positions[k]
		if pos == 0 {
			return
		}
		delete(positions, k)
		if pos == i+1 {
			continue
		}
		if !strings.EqualFold(columns[i].dataType, columns[pos-1].dataType) ||
			!types.Identical(info.TypeOf(arg), info.TypeOf(args[pos-1])) {
			return
		}
		if first == 0 {
			first, expected = i+1, pos
		}
	}
	if first != 0 {
		add(first, "order", fmt.Sprintf("Possible Scan order mismatch: destination %d matches output %d by name", first, expected))
	}
}
