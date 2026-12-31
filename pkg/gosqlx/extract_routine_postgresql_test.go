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

func checkRoutineColumns(t *testing.T, dialect keywords.SQLDialect, sql string, want []gosqlx.QualifiedName) {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements, want one routine", len(tree.Statements))
	}
	routine, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok || routine.Body == nil || len(routine.Body.Statements) == 0 {
		t.Fatal("routine body was not decoded")
	}
	var wantSimple []string
	for _, name := range want {
		wantSimple = append(wantSimple, name.Name)
	}
	slices.Sort(wantSimple)
	wantSimple = slices.Compact(wantSimple)
	if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, wantSimple) {
		t.Errorf("columns = %q, want %q", got, wantSimple)
	}
	if got := gosqlx.ExtractColumnsQualified(tree); !slices.Equal(got, want) {
		t.Errorf("qualified columns = %v, want %v", got, want)
	}
}

func TestExtractPostgreSQLQualifiedVariables(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      []gosqlx.QualifiedName
	}{
		{"parameter", "CREATE FUNCTION f(x integer) RETURNS integer AS $$ BEGIN RETURN f.x; END; $$ LANGUAGE plpgsql;", nil},
		{"block local", "DO $$<<blk>> DECLARE v int; BEGIN PERFORM blk.v; END;$$;", nil},
		{"record", "DO $$DECLARE r record; BEGIN SELECT 1 AS n INTO r; PERFORM r.n; END;$$;", nil},
		{"labeled record", "DO $$<<blk>> DECLARE r t%ROWTYPE; BEGIN PERFORM blk.r.n; END;$$;", nil},
		{"table alias", "DO $$DECLARE r int; BEGIN PERFORM r.id FROM t AS r; END;$$;", []gosqlx.QualifiedName{{Table: "r", Name: "id"}}},
		{"block label ends at block", "DO $$BEGIN <<blk>> DECLARE v int; BEGIN PERFORM blk.v; END; PERFORM blk.v FROM t AS blk; END;$$;", []gosqlx.QualifiedName{{Table: "blk", Name: "v"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRoutineColumns(t, keywords.DialectPostgreSQL, tc.sql, tc.want)
		})
	}
}

func TestExtractPostgreSQLSQLTableOutputs(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"literal", "CREATE FUNCTION f() RETURNS TABLE(id integer) AS $$ SELECT id FROM t $$ LANGUAGE SQL;"},
		{"atomic", "CREATE FUNCTION f() RETURNS TABLE(id integer) LANGUAGE SQL BEGIN ATOMIC SELECT id FROM t; END;"},
		{"input binding", "CREATE FUNCTION f(p integer) RETURNS TABLE(id integer) AS $$ SELECT id FROM t WHERE id = p $$ LANGUAGE SQL;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRoutineColumns(t, keywords.DialectPostgreSQL, tc.sql, []gosqlx.QualifiedName{{Name: "id"}})
		})
	}
	t.Run("procedural output binding", func(t *testing.T) {
		checkRoutineColumns(t, keywords.DialectPostgreSQL,
			"CREATE FUNCTION f() RETURNS TABLE(id integer) AS $$ BEGIN id := 1; RETURN NEXT; END; $$ LANGUAGE plpgsql;", nil)
	})
}

func TestExtractPostgreSQLTriggerVariables(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      []gosqlx.QualifiedName
	}{
		{"anonymous", "DO $$BEGIN PERFORM id FROM t WHERE tg_op IS NULL; END;$$;", []gosqlx.QualifiedName{{Name: "id"}, {Name: "tg_op"}}},
		{"ordinary function", "CREATE FUNCTION f() RETURNS int AS $$ BEGIN PERFORM new, old, tg_table_name FROM t; RETURN 1; END; $$ LANGUAGE plpgsql;", []gosqlx.QualifiedName{{Name: "new"}, {Name: "old"}, {Name: "tg_table_name"}}},
		{"row trigger", "CREATE FUNCTION f() RETURNS pg_catalog.trigger AS $$ BEGIN PERFORM tg_op, tg_table_name, old, new, new.id; RETURN new; END; $$ LANGUAGE plpgsql;", []gosqlx.QualifiedName{{Table: "new", Name: "id"}}},
		{"event trigger", "CREATE FUNCTION f() RETURNS event_trigger AS $$ BEGIN PERFORM tg_event, tg_tag; END; $$ LANGUAGE plpgsql;", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRoutineColumns(t, keywords.DialectPostgreSQL, tc.sql, tc.want)
		})
	}
}

func TestExtractPostgreSQLQuotedBindings(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      []gosqlx.QualifiedName
	}{
		{"quoted declaration", `DO $$DECLARE "X" int; BEGIN PERFORM x FROM t; END;$$;`, []gosqlx.QualifiedName{{Name: "x"}}},
		{"quoted reference", `DO $$DECLARE x int; BEGIN PERFORM "X" FROM t; END;$$;`, []gosqlx.QualifiedName{{Name: "X"}}},
		{"quoted match", `DO $$DECLARE "X" int; BEGIN PERFORM "X"; END;$$;`, nil},
		{"unquoted match", `DO $$DECLARE X int; BEGIN PERFORM x; END;$$;`, nil},
		{"quoted qualifier", `DO $$<<"Blk">> DECLARE "V" int; BEGIN PERFORM "Blk"."V"; END;$$;`, nil},
		{"different parameter case", `CREATE FUNCTION f("X" integer) RETURNS integer AS $$ BEGIN PERFORM x FROM t; RETURN 1; END; $$ LANGUAGE plpgsql;`, []gosqlx.QualifiedName{{Name: "x"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRoutineColumns(t, keywords.DialectPostgreSQL, tc.sql, tc.want)
		})
	}
}

func TestExtractPostgreSQLLoopBounds(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      []gosqlx.QualifiedName
	}{
		{"bound column", "DO $$BEGIN FOR i IN 1..(SELECT max(i) FROM t) LOOP NULL; END LOOP; END;$$;", []gosqlx.QualifiedName{{Name: "i"}}},
		{"outer binding", "DO $$DECLARE i int; BEGIN FOR i IN 1..i LOOP PERFORM i; END LOOP; END;$$;", nil},
		{"body binding", "DO $$BEGIN FOR i IN 1..2 LOOP PERFORM i; END LOOP; END;$$;", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRoutineColumns(t, keywords.DialectPostgreSQL, tc.sql, tc.want)
		})
	}
}
