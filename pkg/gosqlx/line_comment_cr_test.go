// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/highlight"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestLoneCRLineCommentConsumers(t *testing.T) {
	const sql = "select id from invoices -- only this customer\rwhere customer_id=17"
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectDuckDB} {
		got, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), d)
		if err != nil || !strings.Contains(strings.ToLower(got), "\nwhere customer_id = 17") {
			t.Errorf("%s: got %q, %v", d, got, err)
		}
		var comment, where bool
		for _, s := range gosqlx.Highlight(sql, highlight.WithDialect(d)) {
			comment = comment || s.Category == highlight.Comment && s.Text(sql) == "-- only this customer"
			where = where || s.Category == highlight.Keyword && s.Text(sql) == "where"
		}
		if !comment || !where {
			t.Errorf("%s: highlighted comment=%t WHERE=%t", d, comment, where)
		}
	}
	for _, d := range keywords.AllDialects() {
		want := 1
		if d == keywords.DialectPostgreSQL || d == keywords.DialectRedshift || d == keywords.DialectDuckDB {
			want = 2
		}
		if parts := gosqlx.SplitStatements(sql+"; SELECT 2", string(d)); len(parts) != want {
			t.Errorf("%s: split %q", d, parts)
		}
		if parts := gosqlx.SplitScript(sql+"; SELECT 2", string(d)); len(parts) != want {
			t.Errorf("%s: script %+v", d, parts)
		}
	}
}
