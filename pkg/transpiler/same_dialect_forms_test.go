// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestSameDialectKeepsEngineForms: a form the dialect itself has is written
// back, also when the script must be rendered to get its missing semicolons.
func TestSameDialectKeepsEngineForms(t *testing.T) {
	for _, tc := range []struct {
		d        keywords.SQLDialect
		sql, has string
	}{
		{keywords.DialectSQLServer, "SELECT @g.STDistance(@h) SELECT 1", "@g.STDistance(@h)"},
		{keywords.DialectSQLServer, "SELECT 1\nPRINT @g.ToString()", "PRINT @g.ToString()"},
		{keywords.DialectSQLServer, "SET @x = @x.method() SELECT 1", "@x.method()"},
		{keywords.DialectSQLServer, "BEGIN PRINT @g.ToString() END", "PRINT @g.ToString()"},
		{keywords.DialectSQLServer, "SET @i = CAST(@d AS xml).value('(/a)[1]', 'int') SELECT @i", "CAST(@d AS xml).value('(/a)[1]', 'int')"},
		{keywords.DialectSQLServer, "PRINT @g.Lat SELECT 1", "@g.Lat"},
		{keywords.DialectSQLServer, "DECLARE @s nvarchar(max) = @g.ToString() SELECT @s", "@g.ToString()"},
	} {
		out, err := transpiler.Transpile(tc.sql, tc.d, tc.d)
		if err != nil {
			t.Errorf("%s %q: %v", tc.d, tc.sql, err)
			continue
		}
		if !strings.Contains(out, tc.has) {
			t.Errorf("%s %q = %q, want it to keep %q", tc.d, tc.sql, out, tc.has)
		}
		again, err := transpiler.Transpile(out, tc.d, tc.d)
		if err != nil || again != out {
			t.Errorf("%s %q: second pass = %q, %v", tc.d, out, again, err)
		}
	}
	// Other targets still refuse it.
	if out, err := transpiler.Transpile("SELECT @g.STDistance(@h) SELECT 1", keywords.DialectSQLServer, keywords.DialectPostgreSQL); err == nil {
		t.Errorf("sqlserver -> postgresql = %q, want a refusal", out)
	}
}
