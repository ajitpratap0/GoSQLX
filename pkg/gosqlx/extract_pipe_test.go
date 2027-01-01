// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestExtract_PipeQuery(t *testing.T) {
	tree, err := ParseWithDialect(`WITH c AS (SELECT k FROM base)
		FROM orders |> JOIN c USING (k) |> WHERE total > 10 |> EXTEND price * qty AS amount
		|> AGGREGATE SUM(amount) AS revenue GROUP BY region |> WHERE revenue > 5
		|> UNION ALL (SELECT region, x FROM archive)`, keywords.DialectBigQuery)
	if err != nil {
		t.Fatal(err)
	}
	tables := ExtractTables(tree)
	slices.Sort(tables)
	if want := []string{"archive", "base", "orders"}; !slices.Equal(tables, want) {
		t.Errorf("tables = %v, want %v", tables, want)
	}
	columns := ExtractColumns(tree)
	slices.Sort(columns)
	if want := []string{"k", "price", "qty", "region", "total", "x"}; !slices.Equal(columns, want) {
		t.Errorf("columns = %v, want %v", columns, want)
	}
}
