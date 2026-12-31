// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

// The steps of a pipe query are checked like the clauses they stand for.
func TestScan_PipeQuery(t *testing.T) {
	for sql, want := range map[string]bool{
		"FROM users |> WHERE id = 1":                                                              false,
		"FROM users |> WHERE id = 1 OR 1=1":                                                       true,
		"FROM users |> SELECT id, name |> UNION ALL (SELECT NULL, NULL, NULL)":                    true,
		"FROM users |> UNION ALL (FROM users |> SELECT password)":                                 true,
		"SELECT id FROM users UNION ALL (FROM INFORMATION_SCHEMA.TABLES |> SELECT table_name)":    true,
		"FROM orders |> SELECT id |> UNION ALL (FROM archived_orders |> SELECT id |> LIMIT 1000)": false,
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectBigQuery)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		if got := security.NewScanner().Scan(tree); (len(got.Findings) > 0) != want {
			t.Errorf("%s: findings %+v, want any: %v", sql, got.Findings, want)
		}
	}
}
