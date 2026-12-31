// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

func TestRoutineExtraction(t *testing.T) {
	const sql = `CREATE PROCEDURE p(IN p_id INT)
 BEGIN
   DECLARE v INT;
   DECLARE cur CURSOR FOR SELECT id FROM customers;
   DECLARE EXIT HANDLER FOR SQLEXCEPTION DELETE FROM pending;
   SELECT MAX(amount) INTO v FROM orders WHERE id=P_ID;
   BEGIN
     DECLARE tmp INT;
     SET tmp=V+1;
     SELECT tmp, t.v FROM t;
   END;
   SELECT tmp FROM archive;
 END; SELECT p_id FROM other`
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		tree, err := gosqlx.ParseWithDialect(sql, d)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		if got := gosqlx.ExtractTables(tree); !slices.Equal(got, []string{"archive", "customers", "orders", "other", "pending", "t"}) {
			t.Errorf("%s tables: %v", d, got)
		}
		if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, []string{"amount", "id", "p_id", "tmp", "v"}) {
			t.Errorf("%s columns: %v", d, got)
		}
		cols := gosqlx.ExtractColumnsQualified(tree)
		if len(cols) != 5 || !slices.Contains(cols, gosqlx.QualifiedName{Table: "t", Name: "v"}) {
			t.Errorf("%s qualified: %v", d, cols)
		}
		if got := gosqlx.ExtractFunctions(tree); !slices.Equal(got, []string{"MAX"}) {
			t.Errorf("%s functions: %v", d, got)
		}
	}
}

func TestRoutineWalkConsumers(t *testing.T) {
	for _, tc := range []struct {
		header string
		column int
	}{
		{"CREATE PROCEDURE p()", 56},
		{"CREATE TRIGGER trg AFTER UPDATE ON t FOR EACH ROW", 85},
	} {
		header := tc.header
		sql := header + " BEGIN\n SELECT * FROM orders;\n SET v=SLEEP(5);\n END"
		res, err := gosqlx.LintWithDialect(sql, keywords.DialectMySQL)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, v := range res.Violations {
			if v.Rule == "L016" && v.Location.Line == 2 {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%s: L016 not found once on line 2: %+v", header, res.Violations)
		}
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectMySQL)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		findings := security.NewScanner().Scan(tree).Findings
		// The scanner reports positions in the rendered routine text, as in c00dfe0d.
		if len(findings) != 1 || findings[0].Pattern != security.PatternTimeBased || findings[0].Line != 1 || findings[0].Column != tc.column {
			t.Errorf("%s: expected one time-based finding at 1:%d, got %+v", header, tc.column, findings)
		}
	}
}
