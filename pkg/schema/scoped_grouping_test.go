// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestScopedGroupingNames(t *testing.T) {
	users := schema.NewTable("users")
	for _, name := range []string{"id", "name", "created"} {
		users.AddColumn(&schema.Column{Name: name, DataType: "INT"})
	}
	s := schema.NewSchema("public")
	s.AddTable(users)
	cat := schema.NewCatalog()
	cat.DefaultSchema = "public"
	cat.AddSchema(s)

	check := func(sql string, dialect keywords.SQLDialect) []schema.ValidationError {
		t.Helper()
		tree, err := gosqlx.ParseWithDialect(sql, dialect)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return schema.ValidateQueryScoped(tree, cat)
	}
	for _, sql := range []string{
		`SELECT name, COUNT(*) FROM users GROUP BY 1`,
		`SELECT name AS m, COUNT(*) FROM users GROUP BY m`,
		`SELECT name AS m, id, COUNT(*) AS n FROM users GROUP BY M, 2 ORDER BY m, 3 DESC, n`,
		`SELECT name || 'x' AS m, COUNT(*) FROM users GROUP BY m ORDER BY 1`,
		`SELECT name, id, COUNT(*) FROM users GROUP BY ROLLUP (1, 2)`,
		`SELECT name, COUNT(*) FROM users GROUP BY GROUPING SETS ((1), ())`,
		`SELECT name AS id, COUNT(*) FROM users GROUP BY id, name`,
		`SELECT CURRENT_USER, CURRENT_TIME, LOCALTIMESTAMP FROM users`,
	} {
		if errs := check(sql, "postgresql"); len(errs) != 0 {
			t.Errorf("%s: %v", sql, errs)
		}
	}
	for _, sql := range []string{
		`SELECT name, UPPER(name) AS u, COUNT(*) FROM users GROUP BY ALL`,
	} {
		if errs := check(sql, "snowflake"); len(errs) != 0 {
			t.Errorf("%s: %v", sql, errs)
		}
	}
	for _, sql := range []string{
		`SELECT DATEDIFF(day, created, created) AS d, COUNT(*) FROM users GROUP BY created`,
		`SELECT DATEPART(year, created) FROM users`,
	} {
		if errs := check(sql, "sqlserver"); len(errs) != 0 {
			t.Errorf("%s: %v", sql, errs)
		}
	}
	// What a database rejects is still reported.
	for _, sql := range []string{
		`SELECT name, COUNT(*) FROM users GROUP BY 2`,
		`SELECT name, id, COUNT(*) FROM users GROUP BY 1`,
		`SELECT name, COUNT(*) FROM users GROUP BY 3`,
		`SELECT name AS m, COUNT(*) FROM users GROUP BY missing`,
		// The input column id wins over the alias id.
		`SELECT name AS id, COUNT(*) FROM users GROUP BY id`,
		`SELECT DATEDIFF(day, missing, created) FROM users`,
	} {
		if errs := check(sql, "sqlserver"); len(errs) == 0 {
			t.Errorf("%s: no error", sql)
		}
	}
}
