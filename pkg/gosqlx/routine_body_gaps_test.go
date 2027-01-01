// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func parseRoutineBody(t *testing.T, dialect keywords.SQLDialect, sql string) *ast.AST {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	if len(tree.Statements) != 1 {
		t.Fatalf("%s: got %d statements, want 1", sql, len(tree.Statements))
	}
	if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body == nil {
		t.Fatalf("%s: the body was not decoded", sql)
	}
	return tree
}

// A label may hold digits, be long or be quoted, also right after BEGIN.
func TestMySQLLabelRightAfterBegin(t *testing.T) {
	for _, body := range []string{
		"BEGIN b2: BEGIN SELECT 1; END b2; SELECT 2; END",
		"BEGIN b2:BEGIN SELECT 1; END b2; SELECT 2; END",
		"BEGIN `b2`: BEGIN SELECT 1; END `b2`; SELECT 2; END",
		"BEGIN `my b`: BEGIN SELECT 1; END; SELECT 2; END",
		"BEGIN BEGIN w1: WHILE 1 DO SELECT 1; END WHILE w1; SELECT 2; END; END",
		"b1: BEGIN w2: WHILE @x < 3 DO SET @x = @x + 1; END WHILE w2; SELECT 2; END b1",
		"BEGIN a_label_longer_than_every_keyword: LOOP LEAVE a_label_longer_than_every_keyword; END LOOP; SELECT 2; END",
	} {
		sql := "CREATE PROCEDURE p() " + body
		for _, dialect := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
			tree := parseRoutineBody(t, dialect, sql)
			if got := tree.UncheckedStatements(); len(got) != 0 {
				t.Errorf("%s: unchecked %+v", sql, got)
			}
			parts := gosqlx.SplitStatements(sql+";\nSELECT 3;", string(dialect))
			if len(parts) != 2 {
				t.Errorf("%s: split into %d statements, want 2", sql, len(parts))
			}
		}
	}
}

func TestRoutineStatementsAreChecked(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, `CREATE PROCEDURE p() COMMENT "x" BEGIN SELECT 1; END`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN COMMIT; IF @a THEN TRUNCATE t; END IF; END`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN START TRANSACTION; SELECT 1; COMMIT; END`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN SET NAMES utf8mb4; SET @u = v, SESSION sql_mode = ''; SET SESSION TRANSACTION READ ONLY; END`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN PREPARE st FROM @s; EXECUTE st USING @x; DEALLOCATE PREPARE st; END`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN DO SLEEP(0); SELECT 1; END`},
		{keywords.DialectMariaDB, `CREATE FUNCTION f() RETURNS INT COMMENT "x" DETERMINISTIC RETURN 1`},
		{keywords.DialectOracle, `BEGIN GOTO done; <<done>> NULL; END;`},
		{keywords.DialectOracle, `BEGIN IF x > 1 THEN COMMIT; ELSE LOCK TABLE t IN EXCLUSIVE MODE; END IF; END;`},
		{keywords.DialectPostgreSQL, `DO $$ BEGIN ANALYZE t; END $$`},
		{keywords.DialectPostgreSQL, `DO $$ BEGIN IF true THEN CALL p(1, b => 2); ELSE COMMIT; END IF; END $$`},
		{keywords.DialectPostgreSQL, `DO $$ BEGIN LOOP VACUUM t; END LOOP; END $$`},
	} {
		if got := parseRoutineBody(t, tc.dialect, tc.sql).UncheckedStatements(); len(got) != 0 {
			t.Errorf("%s: unchecked %+v", tc.sql, got)
		}
	}
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectOracle, `BEGIN GOTO; NULL; END;`},
		{keywords.DialectMySQL, `CREATE PROCEDURE p() BEGIN SET a b c; END`},
		{keywords.DialectPostgreSQL, `DO $$ BEGIN ANALYZE nonsense here; END $$`},
	} {
		if got := parseRoutineBody(t, tc.dialect, tc.sql).UncheckedStatements(); len(got) != 1 {
			t.Errorf("%s: unchecked %+v, want one", tc.sql, got)
		}
	}
}

// Cursor attributes and exception names are not columns.
func TestExtractColumnsPLSQLAttributes(t *testing.T) {
	for sql, want := range map[string][]string{
		"CREATE OR REPLACE PROCEDURE p IS v NUMBER; CURSOR c IS SELECT id FROM users; BEGIN DELETE FROM nums; v := SQL%ROWCOUNT; OPEN c; LOOP FETCH c INTO v; EXIT WHEN c%NOTFOUND; END LOOP; EXCEPTION WHEN NO_DATA_FOUND THEN NULL; END;": {"id"},
		"BEGIN UPDATE t SET a = 1; IF SQL%ROWCOUNT = 0 THEN x := SQL%ROWCOUNT + z * SQL%ROWCOUNT; END IF; END;":                                                                                                                             {"a", "x", "z"},
		"DECLARE CURSOR c IS SELECT id FROM t; BEGIN WHILE c%FOUND OR c%NOTFOUND OR NOT c%ISOPEN OR pkg.cur%FOUND LOOP NULL; END LOOP; END;":                                                                                                {"id"},
		"BEGIN x := SQL%BULK_ROWCOUNT(i); y := SQL%BULK_EXCEPTIONS.COUNT; z := SQL%BULK_EXCEPTIONS(j).ERROR_INDEX; END;":                                                                                                                    {"i", "j", "x", "y", "z"},
		"BEGIN INSERT INTO log(n) SELECT SQL%ROWCOUNT FROM dual WHERE r > c%ROWCOUNT; END;":                                                                                                                                                 {"n", "r"},
		"DECLARE v INT; BEGIN DELETE FROM t WHERE a = 1; EXCEPTION WHEN NO_DATA_FOUND OR TOO_MANY_ROWS THEN DELETE FROM t WHERE b = v; WHEN OTHERS THEN RAISE; END;":                                                                        {"a", "b"},
		"BEGIN SELECT a % b INTO x FROM t; END;":          {"a", "b", "x"},
		"BEGIN CASE WHEN d = 1 THEN NULL; END CASE; END;": {"d"},
	} {
		got := gosqlx.ExtractColumns(parseRoutineBody(t, keywords.DialectOracle, sql))
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", sql, got, want)
		}
	}
}
