// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A call without arguments has no date part to look at.
func TestValidateQueryScopedCallsWithoutArguments(t *testing.T) {
	s, err := schema.LoadFromDDL("CREATE TABLE b (id INT, z INT)")
	if err != nil {
		t.Fatal(err)
	}
	cat := schema.NewCatalog()
	cat.DefaultSchema = s.Name
	cat.AddSchema(s)
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		bad     bool
	}{
		{keywords.DialectMySQL, "SELECT ROW_NUMBER() OVER (ORDER BY id) AS n FROM b", false},
		{keywords.DialectSQLite, "SELECT RANK() OVER (PARTITION BY z ORDER BY id DESC) AS r FROM b", false},
		{keywords.DialectPostgreSQL, "SELECT id FROM b WHERE z < now()", false},
		{keywords.DialectSQLServer, "SELECT id FROM b WHERE z < DATEADD(day, 1, GETDATE())", false},
		{keywords.DialectPostgreSQL, "SELECT MAX(z) FROM b HAVING MAX(z) < now()", false},
		{keywords.DialectMySQL, "SELECT ROW_NUMBER() OVER (ORDER BY nope) AS n FROM b", true},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			found := schema.ValidateQueryScoped(tree, cat)
			if (len(found) > 0) != tc.bad {
				t.Fatalf("found %v, want a finding: %v", found, tc.bad)
			}
		})
	}
}
