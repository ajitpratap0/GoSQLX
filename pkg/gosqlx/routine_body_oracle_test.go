// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

func TestOracleRoutineExtractionAndLint(t *testing.T) {
	const sql = `CREATE PROCEDURE p(p_id IN NUMBER) IS
  v NUMBER;
  CURSOR cur(limit_id NUMBER) IS SELECT id FROM customers WHERE id < LIMIT_ID;
  PROCEDURE write_audit(msg IN NUMBER) IS
  BEGIN
    INSERT INTO audit_log VALUES (MSG, P_ID, v);
  END;
BEGIN
  SELECT MAX(amount) INTO V FROM orders WHERE id = P_ID;
  DECLARE
    tmp NUMBER := v;
  BEGIN
    SELECT tmp, t.v INTO v, tmp FROM t;
    SELECT * INTO tmp FROM items;
  END;
  FOR flag IN (SELECT flag FROM feature_flags) LOOP
    INSERT INTO audit_log VALUES (flag);
  END LOOP;
  SELECT tmp FROM archive;
END;
SELECT p_id FROM other`
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if got := gosqlx.ExtractTables(tree); !slices.Equal(got, []string{"archive", "audit_log", "customers", "feature_flags", "items", "orders", "other", "t"}) {
		t.Errorf("tables: %v", got)
	}
	if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, []string{"amount", "flag", "id", "p_id", "tmp", "v"}) {
		t.Errorf("columns: %v", got)
	}
	cols := gosqlx.ExtractColumnsQualified(tree)
	if len(cols) != 6 || !slices.Contains(cols, gosqlx.QualifiedName{Table: "t", Name: "v"}) {
		t.Errorf("qualified columns: %v", cols)
	}
	if got := gosqlx.ExtractFunctions(tree); !slices.Equal(got, []string{"MAX"}) {
		t.Errorf("functions: %v", got)
	}
	res, err := gosqlx.LintWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, v := range res.Violations {
		if v.Rule == "L016" {
			lines = append(lines, v.Location.Line)
		}
	}
	if !slices.Equal(lines, []int{14}) {
		t.Errorf("L016 lines: %v, want [14]", lines)
	}
}

func TestOracleRoutineSecurityScansOriginalText(t *testing.T) {
	const block = `BEGIN
 SELECT x INTO OUTFILE 'out.txt' FROM t;
 CALL sys.exec('command');
 v := SLEEP(1);
 EXECUTE IMMEDIATE v;
END;`
	for _, header := range []string{"", "CREATE PROCEDURE p IS ", "CREATE TRIGGER trg AFTER UPDATE ON t "} {
		t.Run(header, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(header+block, keywords.DialectOracle)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			stmt := tree.Statements[0]
			if tr, ok := stmt.(*ast.CreateTriggerStatement); ok {
				stmt = tr.Body[0]
			}
			u, ok := stmt.(*ast.UtilityStatement)
			if !ok || u.Body == nil {
				t.Fatalf("expected body on %T", stmt)
			}
			scanner := security.NewScanner()
			got := scanner.Scan(tree)
			body := u.Body
			u.Body = nil
			want := scanner.Scan(tree)
			u.Body = body
			if !reflect.DeepEqual(got, want) {
				t.Errorf("with analysis: %+v\ntext only: %+v", got, want)
			}
			for _, pattern := range []security.PatternType{security.PatternOutOfBand, security.PatternTimeBased, security.PatternDangerousFunc} {
				if !slices.ContainsFunc(want.Findings, func(f security.Finding) bool { return f.Pattern == pattern }) {
					t.Errorf("missing %s finding: %+v", pattern, want.Findings)
				}
			}
		})
	}
}
