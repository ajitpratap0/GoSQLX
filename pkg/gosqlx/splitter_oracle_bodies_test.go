package gosqlx

import (
	"reflect"
	"testing"
)

// TestSplitStatements_OraclePLSQLBodies pins that the splitter keeps the
// constructs the parser's block scanner keeps whole.
func TestSplitStatements_OraclePLSQLBodies(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want []string
	}{
		{"compound trigger",
			"CREATE OR REPLACE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT; END trg; SELECT 1 FROM dual",
			[]string{"CREATE OR REPLACE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT; END trg", " SELECT 1 FROM dual"}},
		{"compound trigger rows",
			"CREATE TRIGGER trg FOR INSERT ON t COMPOUND TRIGGER v NUMBER; BEFORE EACH ROW IS BEGIN v := 1; END BEFORE EACH ROW; INSTEAD OF EACH ROW IS BEGIN NULL; END INSTEAD OF EACH ROW; END trg; SELECT 2 FROM dual",
			[]string{"CREATE TRIGGER trg FOR INSERT ON t COMPOUND TRIGGER v NUMBER; BEFORE EACH ROW IS BEGIN v := 1; END BEFORE EACH ROW; INSTEAD OF EACH ROW IS BEGIN NULL; END INSTEAD OF EACH ROW; END trg", " SELECT 2 FROM dual"}},
		{"type body",
			"CREATE TYPE BODY pt AS MEMBER FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; STATIC PROCEDURE p IS BEGIN NULL; END; END; SELECT 1 FROM dual",
			[]string{"CREATE TYPE BODY pt AS MEMBER FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; STATIC PROCEDURE p IS BEGIN NULL; END; END", " SELECT 1 FROM dual"}},
		{"type body constructor",
			"CREATE TYPE BODY pt AS CONSTRUCTOR FUNCTION pt(SELF IN OUT NOCOPY pt) RETURN SELF AS RESULT IS BEGIN RETURN; END; END; SELECT 1 FROM dual",
			[]string{"CREATE TYPE BODY pt AS CONSTRUCTOR FUNCTION pt(SELF IN OUT NOCOPY pt) RETURN SELF AS RESULT IS BEGIN RETURN; END; END", " SELECT 1 FROM dual"}},
		{"type spec unaffected",
			"CREATE TYPE pt AS OBJECT (a NUMBER, MEMBER FUNCTION f RETURN NUMBER); SELECT 1 FROM dual",
			[]string{"CREATE TYPE pt AS OBJECT (a NUMBER, MEMBER FUNCTION f RETURN NUMBER)", " SELECT 1 FROM dual"}},
		{"with function",
			"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual; SELECT 2 FROM dual",
			[]string{"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual", " SELECT 2 FROM dual"}},
		{"with two declarations",
			"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; PROCEDURE p IS BEGIN NULL; END; SELECT f(1) FROM dual; SELECT 2 FROM dual",
			[]string{"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; PROCEDURE p IS BEGIN NULL; END; SELECT f(1) FROM dual", " SELECT 2 FROM dual"}},
		{"cte named function",
			"WITH function AS (SELECT 1 x FROM dual) SELECT * FROM function; SELECT 2 FROM dual",
			[]string{"WITH function AS (SELECT 1 x FROM dual) SELECT * FROM function", " SELECT 2 FROM dual"}},
		{"long name after begin",
			"BEGIN dbms_redefinition.f(1); END; SELECT 1 FROM dual",
			[]string{"BEGIN dbms_redefinition.f(1); END", " SELECT 1 FROM dual"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SplitStatements(tc.sql, "oracle")
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
			assertOneStatementPerPiece(t, tc.name, tc.sql, "oracle")
		})
	}
}
