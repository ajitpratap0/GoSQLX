// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func postgresqlBody(t *testing.T, tree *ast.AST, kind, language string) *ast.RoutineBody {
	t.Helper()
	u, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok || u.Kind != kind || u.SQL() != u.Text || u.Body == nil || u.Body.Language != language {
		t.Fatalf("want %s utility with %s body, got %T %+v", kind, language, tree.Statements[0], tree.Statements[0])
	}
	return u.Body
}

func TestPostgreSQLRoutineForms(t *testing.T) {
	for _, tc := range []struct{ name, sql, kind, children string }{
		{"block", "BEGIN PERFORM 1; END", "BEGIN", "BEGIN(PERFORM)"},
		{"if", "IF x THEN NULL; ELSIF y THEN NULL; ELSEIF z THEN NULL; ELSE NULL; END IF", "IF", "IF(expr NULL) ELSIF(expr NULL) ELSEIF(expr NULL) ELSE(NULL)"},
		{"simple case", "CASE x WHEN 1, 2 THEN NULL; WHEN 3 THEN NULL; ELSE NULL; END CASE", "CASE", "expr WHEN(expr NULL) WHEN(expr NULL) ELSE(NULL)"},
		{"searched case", "CASE WHEN x IS NULL THEN NULL; END CASE", "CASE", "WHEN(expr NULL)"},
		{"loop", "<<again>> LOOP EXIT again; END LOOP again", "LOOP", "LOOP(EXIT)"},
		{"while", "WHILE x > 0 LOOP CONTINUE; END LOOP", "WHILE", "WHILE(expr CONTINUE)"},
		{"numeric for", "FOR i IN REVERSE lo..hi BY step LOOP NULL; END LOOP", "FOR", "expr expr expr expr FOR(NULL)"},
		{"literal range", "FOR i IN 1..3 LOOP NULL; END LOOP", "FOR", "expr expr expr FOR(NULL)"},
		{"query for", "FOR a, b IN SELECT id, name FROM items LOOP NULL; END LOOP", "FOR", "expr expr SELECT FOR(NULL)"},
		{"values for", "FOR a IN VALUES (1), (2) LOOP NULL; END LOOP", "FOR", "expr VALUES FOR(NULL)"},
		{"parenthesized query for", "FOR a IN (SELECT id FROM items) LOOP NULL; END LOOP", "FOR", "expr SELECT FOR(NULL)"},
		{"returning for", "FOR r IN UPDATE items SET id = 1 RETURNING id LOOP NULL; END LOOP", "FOR", "expr UPDATE FOR(NULL)"},
		{"dynamic for", "FOR rec IN EXECUTE stmt USING a, b LOOP NULL; END LOOP", "FOR", "expr expr expr expr FOR(NULL)"},
		{"bound cursor for", "FOR rec IN cur LOOP NULL; END LOOP", "FOR", "expr FOR(NULL)"},
		{"cursor arguments for", "FOR rec IN cur(a := x, b => y) LOOP NULL; END LOOP", "FOR", "expr expr expr FOR(NULL)"},
		{"foreach", "FOREACH x SLICE 1 IN ARRAY arr LOOP NULL; END LOOP", "FOREACH", "expr expr expr FOREACH(NULL)"},
		{"foreach list", "FOREACH x, y IN ARRAY arr LOOP NULL; END LOOP", "FOREACH", "expr expr expr FOREACH(NULL)"},
		{"exit", "EXIT again WHEN x > 1", "EXIT", "expr"},
		{"continue", "CONTINUE WHEN x IS NULL", "CONTINUE", "expr"},
		{"assign colon", "x := abs(y)", "ASSIGN", "expr expr"},
		{"assign equals", "rec.x = y + 1", "ASSIGN", "expr expr"},
		{"assign subscript", "a[1] := y", "ASSIGN", "expr expr"},
		{"return void", "RETURN", "RETURN", ""},
		{"return value", "RETURN x", "RETURN", "expr"},
		{"return next", "RETURN NEXT x", "RETURN NEXT", "expr"},
		{"return next out", "RETURN NEXT", "RETURN NEXT", ""},
		{"return query", "RETURN QUERY SELECT x FROM t", "RETURN QUERY", "SELECT"},
		{"return dynamic query", "RETURN QUERY EXECUTE stmt USING x, y", "RETURN QUERY", "expr expr expr"},
		{"perform", "PERFORM abs(x) FROM t", "PERFORM", "SELECT"},
		{"execute into using", "EXECUTE stmt INTO STRICT x, y USING id", "EXECUTE", "expr expr expr expr"},
		{"execute using into", "EXECUTE stmt USING id INTO x", "EXECUTE", "expr expr expr"},
		{"raise plain", "RAISE", "RAISE", ""},
		{"raise format", "RAISE NOTICE 'x %', x USING DETAIL = d", "RAISE", "expr expr expr"},
		{"raise state", "RAISE SQLSTATE '22012'", "RAISE", "expr"},
		{"raise condition", "RAISE EXCEPTION division_by_zero", "RAISE", ""},
		{"raise using", "RAISE USING MESSAGE = msg", "RAISE", "expr"},
		{"assert", "ASSERT x > 0, msg", "ASSERT", "expr expr"},
		{"diagnostics", "GET CURRENT DIAGNOSTICS n = ROW_COUNT", "GET DIAGNOSTICS", "expr"},
		{"stacked diagnostics", "GET STACKED DIAGNOSTICS msg := MESSAGE_TEXT, detail = PG_EXCEPTION_DETAIL", "GET DIAGNOSTICS", "expr expr"},
		{"open cursor", "OPEN cur(a => x, b := y)", "OPEN", "expr expr"},
		{"open query", "OPEN cur NO SCROLL FOR SELECT id FROM t", "OPEN", "SELECT"},
		{"open dynamic query", "OPEN cur FOR EXECUTE stmt USING x", "OPEN", "expr expr"},
		{"fetch", "FETCH ABSOLUTE n FROM cur INTO x, y", "FETCH", "expr expr expr"},
		{"fetch direction in", "FETCH RELATIVE n + 1 IN cur INTO x", "FETCH", "expr expr"},
		{"fetch cursor", "FETCH cur INTO x", "FETCH", "expr"},
		{"move", "MOVE BACKWARD ALL IN cur", "MOVE", ""},
		{"move count", "MOVE 5 FROM cur", "MOVE", "expr"},
		{"close", "CLOSE cur", "CLOSE", ""},
		{"null", "NULL", "NULL", ""},
		{"select into strict", "SELECT x INTO STRICT v FROM t", "SELECT INTO", "expr SELECT"},
		{"select into final", "SELECT x FROM t INTO v", "SELECT INTO", "expr SELECT"},
		{"with select into", "WITH c AS (SELECT id FROM t) SELECT id INTO v FROM c", "WITH INTO", "expr SELECT"},
		{"returning into", "INSERT INTO t VALUES (x) RETURNING id INTO v", "INSERT INTO", "expr INSERT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseWith(t, "DO $$ BEGIN "+tc.sql+"; END $$", keywords.DialectPostgreSQL)
			body := postgresqlBody(t, tree, "DO", "plpgsql")
			root := procedural(t, body.Statements[0], "BEGIN")
			s := procedural(t, root.Parts[0].Statements[0], tc.kind)
			if got := procedureShape(t, s); got != tc.children {
				t.Errorf("children = %q, want %q", got, tc.children)
			}
			if got := tree.UncheckedStatements(); len(got) != 0 {
				t.Errorf("unchecked = %+v", got)
			}
		})
	}
}

func TestPostgreSQLRoutineDeclarationsAndHandlers(t *testing.T) {
	tree := parseWith(t, `DO $proc$ <<outer>>
DECLARE
  v CONSTANT numeric(5,2) NOT NULL := 2;
  stamp events.created_at%TYPE;
  row events%ROWTYPE;
  a ALIAS FOR $1;
  cur NO SCROLL CURSOR (arg integer) FOR SELECT id FROM events WHERE id = arg;
BEGIN
  DECLARE local text DEFAULT 'ok'; BEGIN PERFORM local; END;
  <<again>> LOOP EXIT again WHEN v > 0; END LOOP again;
EXCEPTION WHEN division_by_zero OR SQLSTATE '22012' THEN RAISE NOTICE '%', v;
          WHEN OTHERS THEN NULL;
END outer; $proc$`, keywords.DialectPostgreSQL)
	body := postgresqlBody(t, tree, "DO", "plpgsql")
	block := procedural(t, body.Statements[0], "BEGIN")
	if want := []string{"v", "stamp", "row", "a", "cur"}; !reflect.DeepEqual(block.Names, want) || block.Label != "outer" {
		t.Errorf("block names %v, label %q", block.Names, block.Label)
	}
	if got := procedureShape(t, block); got != "DECLARE(DECLARE DECLARE DECLARE DECLARE DECLARE) BEGIN(BEGIN LOOP) EXCEPTION WHEN(expr RAISE) EXCEPTION WHEN(expr NULL)" {
		t.Errorf("block children = %s", got)
	}
	for i, want := range []string{"expr", "", "", "", "SELECT"} {
		s := procedural(t, block.Parts[0].Statements[i], "DECLARE")
		if got := procedureShape(t, s); got != want {
			t.Errorf("declaration %d children = %s, want %s", i, got, want)
		}
	}
	loop := procedural(t, block.Parts[1].Statements[1], "LOOP")
	if exit := procedural(t, loop.Parts[0].Statements[0], "EXIT"); loop.Label != "again" || exit.Label != "again" {
		t.Errorf("labels: loop %q, exit %q", loop.Label, exit.Label)
	}
	if got := tree.UncheckedStatements(); len(got) != 0 {
		t.Errorf("unchecked = %+v", got)
	}
}

func TestPostgreSQLRoutineHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, sql, kind, language, children string
		dialect                             keywords.SQLDialect
	}{
		{"before", "CREATE FUNCTION f(a int DEFAULT 1) RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN a; END $$", "CREATE FUNCTION", "plpgsql", "BEGIN", keywords.DialectPostgreSQL},
		{"after", "CREATE OR REPLACE PROCEDURE p(INOUT a int) AS $foo$ BEGIN NULL; END; $foo$ LANGUAGE plpgsql", "CREATE PROCEDURE", "plpgsql", "BEGIN", keywords.DialectPostgreSQL},
		{"quoted", "CREATE FUNCTION f() RETURNS text AS 'BEGIN RETURN ''it''''s''; END;' LANGUAGE 'plpgsql'", "CREATE FUNCTION", "plpgsql", "BEGIN", keywords.DialectPostgreSQL},
		{"sql", "CREATE FUNCTION f(a integer, double precision) RETURNS int LANGUAGE sql STABLE AS $$ SELECT a; SELECT 2 $$", "CREATE FUNCTION", "sql", "SELECT SELECT", keywords.DialectPostgreSQL},
		{"atomic", "CREATE PROCEDURE p() LANGUAGE sql BEGIN ATOMIC INSERT INTO t VALUES (1); SELECT 2; END", "CREATE PROCEDURE", "sql", "BEGIN ATOMIC", keywords.DialectPostgreSQL},
		{"inline return", "CREATE FUNCTION f(a int) RETURNS int RETURN a + 1", "CREATE FUNCTION", "sql", "RETURN", keywords.DialectPostgreSQL},
		{"do after", "DO $$ BEGIN NULL; END $$ LANGUAGE plpgsql", "DO", "plpgsql", "BEGIN", keywords.DialectPostgreSQL},
		{"do before", "DO LANGUAGE plpgsql $p$ BEGIN NULL; END $p$", "DO", "plpgsql", "BEGIN", keywords.DialectPostgreSQL},
		{"redshift", "CREATE OR REPLACE PROCEDURE p(a int) NONATOMIC AS $$ BEGIN RAISE INFO 'x %', a; END; $$ LANGUAGE plpgsql", "CREATE PROCEDURE", "plpgsql", "BEGIN", keywords.DialectRedshift},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseWith(t, tc.sql+"; SELECT 42", tc.dialect)
			body := postgresqlBody(t, tree, tc.kind, tc.language)
			if got := procedureShape(t, body); got != tc.children || len(tree.Statements) != 2 {
				t.Errorf("children = %q, %d top-level statements", got, len(tree.Statements))
			}
			if tc.name == "sql" && !reflect.DeepEqual(body.Names, []string{"a"}) {
				t.Errorf("names = %v", body.Names)
			}
			if tc.name == "quoted" {
				block := procedural(t, body.Statements[0], "BEGIN")
				ret := procedural(t, block.Parts[0].Statements[0], "RETURN")
				if got, ok := ret.Exprs[0].(*ast.LiteralValue); !ok || got.Value != "it's" {
					t.Errorf("quoted expression = %+v", ret.Exprs[0])
				}
			}
		})
	}
	for _, sql := range []string{
		"CREATE FUNCTION f() RETURNS int AS $$return 1$$ LANGUAGE plpython3u",
		"CREATE FUNCTION f() RETURNS int AS $$select 1$$",
		"DO $$ BEGIN IF 1 THEN NULL; END; END $$",
		"DO $$ BEGIN <<wrong>> LOOP NULL; END LOOP right; END $$",
	} {
		tree := parseWith(t, sql, keywords.DialectPostgreSQL)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Errorf("unexpected body for %q", sql)
		}
	}
	for _, opt := range []parser.ParserOption{parser.WithStableNameMarks(), parser.WithLegacyExpressionShapes()} {
		tree := parseWith(t, "DO $$ BEGIN NULL; END $$", keywords.DialectPostgreSQL, opt)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Fatal("legacy tree has body")
		}
	}
}

func TestPostgreSQLRoutinePositionsAndUnchecked(t *testing.T) {
	sql := "SELECT 1;\nDO $$\nBEGIN\n  PERFORM abs(x);\n  foobar bad syntax;\n  EXECUTE ;\nEND;\n$$;\nSELECT 2;"
	tree := parseWith(t, sql, keywords.DialectPostgreSQL)
	if len(tree.Statements) != 3 {
		t.Fatalf("got %d outer statements", len(tree.Statements))
	}
	u, ok := tree.Statements[1].(*ast.UtilityStatement)
	if !ok || u.Body == nil {
		t.Fatal("expected DO body")
	}
	block := procedural(t, u.Body.Statements[0], "BEGIN")
	perform := procedural(t, block.Parts[0].Statements[0], "PERFORM")
	if perform.Pos != (models.Location{Line: 4, Column: 3}) || perform.End != (models.Location{Line: 4, Column: 17}) {
		t.Errorf("PERFORM span = %+v", perform.StmtSpan)
	}
	want := []ast.UncheckedStatement{
		{Index: 1, Kind: ast.UncheckedKindUnknown, Pos: models.Location{Line: 5, Column: 3}, Procedural: true},
		{Index: 1, Kind: "EXECUTE", Pos: models.Location{Line: 6, Column: 3}, Procedural: true},
	}
	if got := tree.UncheckedStatements(); !reflect.DeepEqual(got, want) {
		t.Errorf("unchecked = %+v, want %+v", got, want)
	}
	for _, tc := range []struct {
		sql string
		col int
	}{
		{"DO $tag$BEGIN NULL; END$tag$", 15},
		{"DO 'BEGIN RAISE ''x''; NULL; END'", 24},
	} {
		tree := parseWith(t, tc.sql, keywords.DialectPostgreSQL)
		body := postgresqlBody(t, tree, "DO", "plpgsql")
		block := procedural(t, body.Statements[0], "BEGIN")
		items := block.Parts[0].Statements
		s := procedural(t, items[len(items)-1], "NULL")
		if s.Pos != (models.Location{Line: 1, Column: tc.col}) {
			t.Errorf("%s: NULL at %+v", tc.sql, s.Pos)
		}
	}
}

func TestPostgreSQLRoutineScale(t *testing.T) {
	for _, depth := range []int{1, 90, parser.MaxRecursionDepth + 10} {
		sql := "DO $$ " + strings.Repeat("BEGIN ", depth) + strings.Repeat("SELECT 1; ", 5000) + strings.Repeat("END; ", depth) + "$$"
		tree := parseWith(t, sql, keywords.DialectPostgreSQL)
		body := postgresqlBody(t, tree, "DO", "plpgsql")
		stmt := body.Statements[0]
		for i := range depth {
			if leaf, ok := stmt.(*ast.UtilityStatement); ok {
				if depth <= parser.MaxRecursionDepth || i == 0 || leaf.Kind != "BEGIN" {
					t.Fatalf("unexpected leaf at depth %d", i)
				}
				break
			}
			block := procedural(t, stmt, "BEGIN")
			items := block.Parts[0].Statements
			if i == depth-1 && len(items) != 5000 {
				t.Fatalf("got %d statements", len(items))
			}
			stmt = items[0]
		}
		if got := len(tree.UncheckedStatements()); depth > parser.MaxRecursionDepth && got != 1 || depth <= parser.MaxRecursionDepth && got != 0 {
			t.Errorf("depth %d: %d unchecked", depth, got)
		}
	}
}

func TestPostgreSQLRoutineEscapedBodyPositionFallback(t *testing.T) {
	const sql = `CREATE PROCEDURE p() AS E'BEGIN\n NULL; END' LANGUAGE plpgsql`
	tree := parseWith(t, sql, keywords.DialectPostgreSQL)
	body := postgresqlBody(t, tree, "CREATE PROCEDURE", "plpgsql")
	block := procedural(t, body.Statements[0], "BEGIN")
	null := procedural(t, block.Parts[0].Statements[0], "NULL")
	if want := (models.Location{Line: 1, Column: 27}); null.Pos != want {
		t.Errorf("NULL at %+v, want body start %+v", null.Pos, want)
	}
}

func TestPostgreSQLRoutineDepthLimitedCondition(t *testing.T) {
	condition := strings.Repeat("(", parser.MaxRecursionDepth+1) + "true" + strings.Repeat(")", parser.MaxRecursionDepth+1)
	tree := parseWith(t, "DO $$ BEGIN\n  IF "+condition+" THEN NULL; END IF;\n  PERFORM 1; END $$", keywords.DialectPostgreSQL)
	body := postgresqlBody(t, tree, "DO", "plpgsql")
	block := procedural(t, body.Statements[0], "BEGIN")
	if got := tree.UncheckedStatements(); len(got) != 1 || got[0].Kind != "IF" || got[0].Pos.Line != 2 {
		t.Fatalf("unchecked = %+v", got)
	}
	procedural(t, block.Parts[0].Statements[1], "PERFORM")
}
