// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// GoogleSQL names use backticks when they are not bare identifiers.
func (c *metadataCollector) bindGoogleSQLName(name string) {
	if len(name) >= 2 && name[0] == '`' && name[len(name)-1] == '`' {
		name = strings.ReplaceAll(name[1:len(name)-1], "``", "`")
	}
	sc := c.stacks()
	sc.bound = append(sc.bound, name)
}

func (c *metadataCollector) collectGoogleSQLRoutine(r *ast.CreateRoutineStatement, aliases nameList) {
	mark := c.mark()
	for _, p := range r.Params {
		c.bindGoogleSQLName(p.Name)
	}
	// Option keys (description, strict_mode, ...) are not column references.
	for _, opt := range r.BigQuery.Options {
		for _, arg := range opt.Args {
			if pair, ok := arg.(*ast.BinaryExpression); ok && pair.Operator == "=" {
				arg = pair.Right
			}
			c.collectFromNode(arg, aliases)
		}
	}
	c.collectFromNode(r.BigQuery.Expression, aliases)
	for _, stmt := range r.Body {
		c.collectFromNode(stmt, aliases)
	}
	c.release(mark)
}
