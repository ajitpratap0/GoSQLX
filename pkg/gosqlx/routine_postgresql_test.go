// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/safety"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

func TestPostgreSQLRoutineAnalysis(t *testing.T) {
	const sql = `CREATE PROCEDURE p(IN arg integer) LANGUAGE plpgsql AS $$
DECLARE v integer;
BEGIN
  SELECT id INTO STRICT v FROM items WHERE flag = ArG;
  DECLARE inner_name integer; BEGIN
    PERFORM abs(V + inner_name) FROM items;
    PERFORM items.arg FROM items;
  END;
  PERFORM inner_name;
  UPDATE items SET value = v;
END; $$;`
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	wantTables := []string{"items"}
	wantColumns := []string{"arg", "flag", "id", "inner_name", "value"}
	wantQualified := []gosqlx.QualifiedName{{Name: "flag"}, {Name: "id"}, {Name: "inner_name"}, {Name: "value"}, {Table: "items", Name: "arg"}}
	if got := gosqlx.ExtractTables(tree); !reflect.DeepEqual(got, wantTables) {
		t.Errorf("tables = %v, want %v", got, wantTables)
	}
	if got := gosqlx.ExtractColumns(tree); !reflect.DeepEqual(got, wantColumns) {
		t.Errorf("columns = %v, want %v", got, wantColumns)
	}
	if got := gosqlx.ExtractColumnsQualified(tree); !reflect.DeepEqual(got, wantQualified) {
		t.Errorf("qualified columns = %v, want %v", got, wantQualified)
	}
	if got := gosqlx.ExtractFunctions(tree); !reflect.DeepEqual(got, []string{"abs"}) {
		t.Errorf("functions = %v", got)
	}
	selects := 0
	ast.Inspect(tree, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectStatement); ok {
			selects++
			if extras := s.DialectExtras(); extras.Into != nil {
				t.Errorf("SQL SELECT has an INTO clause: %+v", extras.Into)
			}
		}
		return true
	})
	if selects != 4 || len(tree.UncheckedStatements()) != 0 {
		t.Errorf("SELECT count %d, unchecked %+v", selects, tree.UncheckedStatements())
	}
	lint := linter.New(safety.NewUpdateWithoutWhereRule(), safety.NewSelectIntoOutfileRule())
	lint.SetDialect(keywords.DialectPostgreSQL)
	result := lint.LintString(sql, "routine.sql")
	if v := result.Violations; result.Error != nil || result.SyntaxError() != nil || len(v) != 1 || v[0].Rule != "L012" || v[0].Location.Line != 10 || v[0].Location.Column != 3 {
		t.Errorf("lint found %+v, error %v", v, result.Error)
	}
}

const routineSecuritySQL = `CREATE PROCEDURE p() LANGUAGE SQL BEGIN ATOMIC
  SELECT 1 INTO OUTFILE '/tmp/routine-output';
  CALL sys.exec('echo hello');
  SELECT SLEEP(1);
END;`

func TestPostgreSQLRoutineSecurity(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectRedshift} {
		for _, tc := range []struct {
			name, sql string
			columns   []int
		}{
			{"atomic", routineSecuritySQL, []int{129, 57, 102}},
			{"quoted", `CREATE PROCEDURE p() AS 'BEGIN SELECT 1 INTO OUTFILE ''file''; CALL sys.exec(''email''); PERFORM SLEEP(1); END;' LANGUAGE plpgsql`, []int{98, 41, 73}},
			{"dollar", `CREATE PROCEDURE p() AS $$ BEGIN SELECT 1 INTO OUTFILE 'file'; CALL sys.exec('email'); PERFORM SLEEP(1); END; $$ LANGUAGE plpgsql`, nil},
		} {
			t.Run(string(d)+"/"+tc.name, func(t *testing.T) {
				tree, err := gosqlx.ParseWithDialect(tc.sql, d)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(tree)
				u, ok := tree.Statements[0].(*ast.UtilityStatement)
				if !ok || u.Body == nil {
					t.Fatalf("expected parsed routine body, got %T", tree.Statements[0])
				}
				findings := security.NewScanner().Scan(tree).Findings
				if len(findings) != len(tc.columns) {
					t.Fatalf("findings = %+v, want %d", findings, len(tc.columns))
				}
				patterns := []security.PatternType{security.PatternTimeBased, security.PatternOutOfBand, security.PatternDangerousFunc}
				for i, f := range findings {
					if f.Pattern != patterns[i] || f.Line != 1 || f.Column != tc.columns[i] {
						t.Errorf("finding %d = %+v, want %s at 1:%d", i, f, patterns[i], tc.columns[i])
					}
				}
			})
		}
	}
}
