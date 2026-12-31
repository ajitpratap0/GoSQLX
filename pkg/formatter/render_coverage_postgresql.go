// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func writePostgresJoinGroupAlias(sb *strings.Builder, t *ast.TableReference, f *nodeFormatter) {
	sb.WriteByte(' ')
	quote := f.nq(t.AliasQuote)
	if t.AliasAS || ast.TableAliasNeedsAS(t.Alias, quote) {
		sb.WriteString(f.kw("AS"))
		sb.WriteByte(' ')
	}
	sb.WriteString(ast.QuoteTableAliasWith(t.Alias, quote))
	sb.WriteString(ast.TableColumnAliasesSQLWith(t, f.nq))
}

func renderPostgresWithValues(v *ast.Values, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	f.sb.WriteString(renderWith(v.With, f))
	f.sb.WriteString(f.clauseSep())
	body := *v
	body.With = nil
	f.sb.WriteString(f.kw("VALUES"))
	f.sb.WriteString(strings.TrimPrefix(body.SQL(), "VALUES"))
	return f.finishDDL()
}
