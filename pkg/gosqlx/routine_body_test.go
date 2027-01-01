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
	for _, header := range []string{"CREATE PROCEDURE p()", "CREATE TRIGGER trg AFTER UPDATE ON t FOR EACH ROW"} {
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
		// As in c00dfe0d, positions are relative to the stored routine
		// text, in which these line breaks are spaces.
		scanner := security.NewScanner()
		findings := scanner.Scan(tree).Findings
		want := scanner.ScanSQL(header + " BEGIN SELECT * FROM orders; SET v=SLEEP(5); END").Findings
		if len(findings) != 1 || findings[0].Pattern != security.PatternTimeBased || findings[0].Line != 1 || !slices.Equal(findings, want) {
			t.Errorf("%s: got %+v, want one time-based finding matching %+v", header, findings, want)
		}
	}
}

// A parsed body can omit syntax (INTO OUTFILE), a CALL's target, and
// expressions outside the executable statement. Scan the entire text once.
func TestRoutineSecurityText(t *testing.T) {
	scanner := security.NewScanner()
	for _, tc := range []struct {
		sql     string
		pattern security.PatternType
	}{
		{"CREATE PROCEDURE p() BEGIN SELECT 1 INTO OUTFILE '/tmp/x'; END", security.PatternOutOfBand},
		{"CREATE TRIGGER g AFTER UPDATE ON t FOR EACH ROW BEGIN CALL sys.exec('id'); END", security.PatternDangerousFunc},
		{"CREATE EVENT ev ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL SLEEP(1) SECOND DO SELECT 1", security.PatternTimeBased},
		{"CREATE PROCEDURE p() IF x THEN CALL sys.exec('id'); END IF", security.PatternDangerousFunc},
	} {
		for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
			tree, err := gosqlx.ParseWithDialect(tc.sql, d)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			stmt := tree.Statements[0]
			if tr, ok := stmt.(*ast.CreateTriggerStatement); ok {
				stmt = tr.Body[0]
			}
			if u, ok := stmt.(*ast.UtilityStatement); !ok || u.Body == nil {
				t.Fatalf("%s missing body: %+v", d, stmt)
			}
			got, want := scanner.Scan(tree).Findings, scanner.ScanSQL(tc.sql).Findings
			if len(got) != 1 || got[0].Pattern != tc.pattern || !slices.Equal(got, want) {
				t.Errorf("%s %s: got %+v, want %+v", d, tc.sql, got, want)
			}
		}
	}
}

// The variables a language declares itself are not columns; a field of a
// trigger row is one.
func TestRoutineImplicitNames(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		want    []string
	}{
		{keywords.DialectPostgreSQL, "CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP = 'DELETE' AND NOT FOUND THEN RETURN OLD; END IF; NEW.price := 1; RETURN NEW; END $$", []string{"price"}},
		{keywords.DialectPostgreSQL, "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT found FROM t $$", []string{"found"}},
		{keywords.DialectOracle, "CREATE PROCEDURE p IS v tab; BEGIN FOR i IN 1..v.COUNT LOOP DELETE FROM t WHERE x.count = v.LAST; END LOOP; EXCEPTION WHEN OTHERS THEN log_error(SQLERRM); END;", []string{"count"}},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatal(err)
		}
		if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, tc.want) {
			t.Errorf("%s\ncolumns = %q, want %q", tc.sql, got, tc.want)
		}
	}
}
