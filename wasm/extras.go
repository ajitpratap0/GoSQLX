// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm && gosqlx_npm

package main

import (
	"syscall/js"

	"github.com/ajitpratap0/GoSQLX/wasm/internal/bridge"
)

// The npm package exports more than the playground needs. Each function here
// takes strings only: optimize(sql, dialect), checkSchema(sql, ddl, dialect)
// and lineage(sql, ddl, dialect). An empty dialect means generic.
func init() {
	export := func(name string, arity int, call func(a []string) string) {
		js.Global().Set(name, js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) < arity {
				return jsonError("missing argument")
			}
			text := make([]string, arity)
			for i := range text {
				if args[i].Type() != js.TypeString {
					return jsonError("arguments must be strings")
				}
				text[i] = args[i].String()
			}
			return call(text)
		}))
	}
	export("gosqlxOptimize", 2, func(a []string) string { return bridge.OptimizeJSON(a[0], a[1]) })
	export("gosqlxCheckSchema", 3, func(a []string) string { return bridge.CheckSchemaJSON(a[0], a[1], a[2]) })
	export("gosqlxLineage", 3, func(a []string) string { return bridge.LineageJSON(a[0], a[1], a[2]) })
}
