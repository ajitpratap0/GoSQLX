package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCaseOrderColumnMalformed(t *testing.T) {
	cycle := &ast.CaseExpression{}
	cycle.ElseClause = cycle
	for _, expr := range []ast.Expression{
		(*ast.ParenthesizedExpression)(nil), (*ast.CaseExpression)(nil),
		(*ast.CastExpression)(nil), (*ast.CollateExpression)(nil), cycle,
	} {
		if id := caseOrderColumn(expr, true); id != nil {
			t.Errorf("inferred a column from malformed %T", expr)
		}
	}
}

// TestTranspileRefusesEngineOnlyForms: forms only some engines accept fail
// closed instead of being copied into targets that reject or misread them.
func TestTranspileRefusesEngineOnlyForms(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'", keywords.DialectPostgreSQL, keywords.DialectMySQL},
		{"SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'", keywords.DialectPostgreSQL, keywords.DialectSQLServer},
		{"SELECT geography::Point(1,2,4326).STDistance(@g)", keywords.DialectSQLServer, keywords.DialectPostgreSQL},
		{"SELECT NOW() + INTERVAL 1 + 1 HOUR", keywords.DialectMySQL, keywords.DialectPostgreSQL},
		{"SELECT x AT LOCAL FROM t", keywords.DialectOracle, keywords.DialectPostgreSQL},
		{"SELECT TREAT(x AS t) FROM t", keywords.DialectOracle, keywords.DialectPostgreSQL},
		{"SELECT JSON_VALUE(d, '$.a' RETURNING NUMBER) FROM t", keywords.DialectOracle, keywords.DialectPostgreSQL},
		{"SELECT value(p).name FROM t p", keywords.DialectOracle, keywords.DialectPostgreSQL},
		{"SELECT tuple(1, 2).1", keywords.DialectClickHouse, keywords.DialectPostgreSQL},
		{"SELECT PREVIOUS VALUE FOR s", keywords.DialectMariaDB, keywords.DialectMySQL},
		{"SELECT {'a': 1, 'b': 'two'} AS o", keywords.DialectSnowflake, keywords.DialectClickHouse},
	}
	for _, c := range cases {
		if out, err := Transpile(c.sql, c.from, c.to); err == nil {
			t.Errorf("%s -> %s: %q transpiled to %q, want an error", c.from, c.to, c.sql, out)
		} else if !strings.Contains(err.Error(), "no equivalent") {
			t.Errorf("%s -> %s: unexpected error %v", c.from, c.to, err)
		}
	}
	// A target that has the form still gets it.
	if out, err := Transpile("SELECT NOW() + INTERVAL 1 + 1 HOUR", keywords.DialectMySQL, keywords.DialectMariaDB); err != nil || !strings.Contains(out, "INTERVAL 1 + 1 HOUR") {
		t.Errorf("mysql -> mariadb: %q, %v", out, err)
	}
}
