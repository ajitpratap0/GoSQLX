// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestProceduralUnitsPostgresRedshift pins which PostgreSQL procedural units
// Redshift runs, per the Redshift docs (CREATE PROCEDURE takes LANGUAGE
// plpgsql only; CREATE FUNCTION takes LANGUAGE sql or plpythonu with an
// AS $$ body; no DO, CREATE TRIGGER, CREATE EVENT TRIGGER or CREATE TYPE),
// and which Redshift units PostgreSQL runs (not plpythonu, removed in
// PostgreSQL 15, nor Lambda UDFs or Python libraries). Kept units are copied
// as written; the rest get the procedural-body refusal at the unit.
func TestProceduralUnitsPostgresRedshift(t *testing.T) {
	cases := []struct {
		from, to keywords.SQLDialect
		sql      string
		kept     bool
	}{
		// PostgreSQL -> Redshift: kept.
		{pg, rs, "CREATE OR REPLACE PROCEDURE p() AS $$ BEGIN INSERT INTO t VALUES (1); END; $$ LANGUAGE plpgsql", true},
		{pg, rs, "CREATE PROCEDURE p(a int) LANGUAGE plpgsql AS $$ BEGIN INSERT INTO t VALUES (a); END $$", true},
		{pg, rs, "CREATE PROCEDURE p() LANGUAGE 'plpgsql' AS $$ BEGIN NULL; END $$", true},
		{pg, rs, "CREATE FUNCTION f(int) RETURNS int STABLE AS $$ SELECT $1 + 1 $$ LANGUAGE sql", true},
		{pg, rs, "CREATE OR REPLACE FUNCTION f(int) RETURNS int IMMUTABLE AS 'SELECT $1 + 1' LANGUAGE SQL", true},
		{pg, rs, "CREATE FUNCTION f_py(a int) RETURNS int STABLE AS $$ return a $$ LANGUAGE plpythonu", true},
		{pg, rs, "CREATE FUNCTION f() RETURNS text STABLE AS $$ SELECT 'LANGUAGE plpgsql' $$ LANGUAGE sql", true},
		{pg, rs, "CALL p(1)", true},
		{pg, rs, "DECLARE c CURSOR FOR SELECT 1", true},
		// PostgreSQL -> Redshift: refused.
		{pg, rs, "DO $$ BEGIN RAISE NOTICE 'x'; END $$", false},
		{pg, rs, "DO LANGUAGE plpgsql $$ BEGIN RAISE NOTICE 'x'; END $$", false},
		{pg, rs, "CREATE FUNCTION f(a int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN a; END $$", false},
		{pg, rs, "CREATE OR REPLACE FUNCTION f(int) RETURNS int AS $$ BEGIN RETURN $1; END $$ LANGUAGE plpgsql", false},
		{pg, rs, "CREATE FUNCTION f(int) RETURNS int AS $$ BEGIN RETURN $1; END $$ LANGUAGE 'plpgsql'", false},
		{pg, rs, "CREATE FUNCTION f(a int) RETURNS int LANGUAGE plpython3u AS $$ return a $$", false},
		{pg, rs, "CREATE FUNCTION f(a int) RETURNS int AS 'f.so', 'f' LANGUAGE C", false},
		{pg, rs, "CREATE FUNCTION f(a int) RETURNS int RETURN a + 1", false},
		{pg, rs, "CREATE FUNCTION f(a int) RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT a + 1; END", false},
		{pg, rs, "CREATE PROCEDURE p() LANGUAGE sql AS $$ INSERT INTO t VALUES (1) $$", false},
		{pg, rs, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", false},
		{pg, rs, "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", false},
		{pg, rs, "CREATE CONSTRAINT TRIGGER ct AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", false},
		{pg, rs, "CREATE EVENT TRIGGER et ON ddl_command_start EXECUTE FUNCTION f()", false},
		{pg, rs, "CREATE TYPE mood AS ENUM ('a', 'b')", false},
		// Redshift -> PostgreSQL: kept.
		{rs, pg, "CREATE OR REPLACE PROCEDURE p() AS $$ BEGIN INSERT INTO t VALUES (1); END; $$ LANGUAGE plpgsql", true},
		{rs, pg, "CREATE FUNCTION f_x(int) RETURNS int STABLE AS $$ SELECT $1 + 1 $$ LANGUAGE sql", true},
		{rs, pg, "CALL p(1)", true},
		// Redshift -> PostgreSQL: refused.
		{rs, pg, "CREATE FUNCTION f_x(a int) RETURNS int STABLE AS $$ return a $$ LANGUAGE plpythonu", false},
		{rs, pg, "CREATE EXTERNAL FUNCTION f_l(int) RETURNS int VOLATILE LAMBDA 'f' IAM_ROLE 'arn:aws:iam::1:role/r'", false},
		{rs, pg, "CREATE LIBRARY l LANGUAGE plpythonu FROM 's3://b/x.zip'", false},
		// Event triggers and MySQL events belong to their engine.
		{pg, my, "CREATE EVENT TRIGGER et ON ddl_command_start EXECUTE FUNCTION f()", false},
		{pg, ora, "CREATE EVENT TRIGGER et ON ddl_command_start EXECUTE FUNCTION f()", false},
		{my, pg, "CREATE EVENT ev ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t", false},
		{my, rs, "CREATE EVENT ev ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t", false},
		{my, ora, "CREATE EVENT ev ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t", false},
		{my, mar, "CREATE EVENT ev ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t", true},
		{my, gen, "CREATE EVENT ev ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t", true},
		// External functions and libraries run outside SQL, in one engine.
		{sf, pg, "CREATE EXTERNAL FUNCTION f(a INT) RETURNS INT API_INTEGRATION = api AS 'https://x.example/f'", false},
		{rs, ora, "CREATE LIBRARY l LANGUAGE plpythonu FROM 's3://b/x.zip'", false},
		{rs, rs, "CREATE LIBRARY l LANGUAGE plpythonu FROM 's3://b/x.zip'", true},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, tc.from, tc.to)
		if tc.kept {
			if uc != nil || out != tc.sql {
				t.Errorf("%s->%s %q = (%q, %v), want it kept", tc.from, tc.to, tc.sql, out, uc)
			}
			continue
		}
		if uc == nil || uc.Output || !strings.Contains(uc.Error(), "(procedural body kept as written) is not supported in "+string(tc.to)) ||
			uc.Pos.Line != 1 || uc.Pos.Column != 1 {
			t.Errorf("%s->%s %q = (%q, %v), want the procedural-body refusal at the unit", tc.from, tc.to, tc.sql, out, uc)
		}
	}
}

// TestRedshiftRoutineGrammar pins the PostgreSQL routines kept for Redshift
// against the Redshift CREATE FUNCTION grammar
// (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_FUNCTION.html:
// argument data types only for a SQL UDF, one of VOLATILE, STABLE or
// IMMUTABLE, RETURNS one data type, a body that is one SELECT clause without
// FROM, INTO, WHERE, GROUP BY, ORDER BY or LIMIT, at most 32 arguments) and
// the CREATE PROCEDURE grammar
// (https://docs.aws.amazon.com/redshift/latest/dg/r_CREATE_PROCEDURE.html:
// arguments [name] [IN|OUT|INOUT] type, at most 32 input and 32 output
// arguments, LANGUAGE plpgsql, SECURITY INVOKER|DEFINER, SET parameter
// {TO|=} value). A refused routine gets the procedural-unit message followed
// by the reason.
func TestRedshiftRoutineGrammar(t *testing.T) {
	args := func(n int, typ string) string { return strings.TrimSuffix(strings.Repeat(typ+", ", n), ", ") }
	cases := []struct {
		sql    string
		reason string // "" when kept
	}{
		// CREATE FUNCTION ... LANGUAGE sql: kept.
		{"CREATE FUNCTION f_sql_greater(float, float) RETURNS float STABLE AS $$ SELECT CASE WHEN $1 > $2 THEN $1 ELSE $2 END $$ LANGUAGE sql", ""},
		{"CREATE FUNCTION f() RETURNS int VOLATILE AS $$ SELECT 1 $$ LANGUAGE sql", ""},
		{"CREATE FUNCTION f(date) RETURNS int IMMUTABLE LANGUAGE sql AS $$ SELECT EXTRACT(YEAR FROM $1) $$", ""},
		{"CREATE FUNCTION s.f(double precision, character varying(10), timestamp(3) with time zone, numeric(10, 2), pg_catalog.int4) RETURNS double precision STABLE AS $$ SELECT $1 $$ LANGUAGE sql", ""},
		{"CREATE FUNCTION f(" + args(32, "int") + ") RETURNS int STABLE AS $$ SELECT $32 $$ LANGUAGE sql", ""},
		// CREATE FUNCTION ... LANGUAGE plpythonu: names allowed, the rest of the grammar applies.
		{"CREATE FUNCTION f_py_greater(a float, b float) RETURNS float STABLE AS $$ return max(a, b) $$ LANGUAGE plpythonu", ""},
		{"CREATE FUNCTION f_py(a int) RETURNS int AS $$ return a $$ LANGUAGE plpythonu", "requires one of VOLATILE, STABLE or IMMUTABLE"},
		{"CREATE FUNCTION f_py(IN a int) RETURNS int STABLE AS $$ return a $$ LANGUAGE plpythonu", "argument modes"},
		// CREATE FUNCTION ... LANGUAGE sql: refused.
		{"CREATE FUNCTION f(a int) RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql", "named arguments"},
		{`CREATE FUNCTION f("a" int) RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql`, "named arguments"},
		{"CREATE FUNCTION f(a double precision) RETURNS int STABLE AS $$ SELECT 1 $$ LANGUAGE sql", "named arguments"},
		{"CREATE FUNCTION f(IN int) RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql", "argument modes"},
		{"CREATE FUNCTION f(VARIADIC int[]) RETURNS int STABLE AS $$ SELECT 1 $$ LANGUAGE sql", "argument modes"},
		{"CREATE FUNCTION f(int DEFAULT 1) RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql", "argument defaults"},
		{"CREATE FUNCTION f(int = 1) RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql", "argument defaults"},
		{"CREATE FUNCTION f(" + args(33, "int") + ") RETURNS int STABLE AS $$ SELECT $1 $$ LANGUAGE sql", "at most 32 arguments"},
		{"CREATE FUNCTION f(int) RETURNS int AS $$ SELECT $1 $$ LANGUAGE sql", "requires one of VOLATILE, STABLE or IMMUTABLE"},
		{"CREATE OR REPLACE FUNCTION f(int) RETURNS int AS 'SELECT $1 + 1' LANGUAGE SQL", "requires one of VOLATILE, STABLE or IMMUTABLE"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE IMMUTABLE AS $$ SELECT $1 $$ LANGUAGE sql", "requires one of VOLATILE, STABLE or IMMUTABLE"},
		{"CREATE FUNCTION f() RETURNS SETOF int STABLE AS $$ SELECT 1 $$ LANGUAGE sql", "RETURNS one data type"},
		{"CREATE FUNCTION f() RETURNS TABLE (x int) STABLE AS $$ SELECT 1 $$ LANGUAGE sql", "RETURNS one data type"},
		{"CREATE FUNCTION f() STABLE AS $$ SELECT 1 $$ LANGUAGE sql", "RETURNS one data type"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE STRICT AS $$ SELECT $1 $$ LANGUAGE sql", "takes no STRICT clause"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE SECURITY DEFINER AS $$ SELECT $1 $$ LANGUAGE sql", "takes no SECURITY clause"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE RETURNS NULL ON NULL INPUT AS $$ SELECT $1 $$ LANGUAGE sql", "takes no RETURNS NULL ON NULL INPUT clause"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE COST 1 AS $$ SELECT $1 $$ LANGUAGE sql", "takes no COST clause"},
		{"CREATE FUNCTION f(int) RETURNS int STABLE PARALLEL SAFE AS $$ SELECT $1 $$ LANGUAGE sql", "takes no PARALLEL clause"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT x FROM t WHERE id = $1 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT $1 WHERE $1 > 0 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT $1 ORDER BY 1 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT $1 LIMIT 1 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT 1 UNION SELECT 2 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ WITH c AS (SELECT 1 AS x) SELECT 1 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f(int) RETURNS int IMMUTABLE AS $$ SELECT 1; SELECT 2 $$ LANGUAGE sql", "single SELECT"},
		{"CREATE FUNCTION f() RETURNS int VOLATILE AS $$ INSERT INTO t VALUES (1) $$ LANGUAGE sql", "single SELECT"},
		// CREATE PROCEDURE ... LANGUAGE plpgsql: kept.
		{"CREATE OR REPLACE PROCEDURE test_sp2(f1 IN int, f2 INOUT varchar(256), out_var OUT varchar(256)) AS $$ BEGIN NULL; END; $$ LANGUAGE plpgsql", ""},
		{"CREATE PROCEDURE p(IN a int, OUT b int, INOUT refcursor, int) LANGUAGE plpgsql AS $$ BEGIN NULL; END $$", ""},
		{"CREATE PROCEDURE p() AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql SECURITY DEFINER", ""},
		{"CREATE PROCEDURE p() LANGUAGE plpgsql SECURITY INVOKER SET search_path TO public, s AS $$ BEGIN NULL; END $$", ""},
		{"CREATE PROCEDURE p() AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql SET enable_result_cache_for_session = off", ""},
		{"CREATE PROCEDURE p(" + args(32, "int") + ", " + args(32, "OUT int") + ") AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql", ""},
		// CREATE PROCEDURE ... LANGUAGE plpgsql: refused.
		{"CREATE PROCEDURE p(VARIADIC a int[]) AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql", "argument modes"},
		{"CREATE PROCEDURE p(a int DEFAULT 1) AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql", "argument defaults"},
		{"CREATE PROCEDURE p(" + args(33, "int") + ") AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql", "at most 32 input arguments"},
		{"CREATE PROCEDURE p(" + args(33, "OUT int") + ") AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql", "at most 32 output arguments"},
		{"CREATE PROCEDURE p() AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql SET search_path FROM CURRENT", "SET FROM CURRENT"},
		{"CREATE PROCEDURE p() AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql EXTERNAL SECURITY DEFINER", "takes no EXTERNAL clause"},
		{"CREATE PROCEDURE p() AS $$ BEGIN NULL; END $$ LANGUAGE plpgsql TRANSFORM FOR TYPE int", "takes no TRANSFORM clause"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, pg, rs)
		if tc.reason == "" {
			if uc != nil || out != tc.sql {
				t.Errorf("%q = (%q, %v), want it kept", tc.sql, out, uc)
			}
			continue
		}
		if uc == nil {
			t.Errorf("%q = %q, want refused: %s", tc.sql, out, tc.reason)
			continue
		}
		msg := uc.Error()
		if !strings.Contains(msg, "(procedural body kept as written) is not supported in redshift: ") ||
			!strings.Contains(msg, tc.reason) || uc.Pos.Line != 1 || uc.Pos.Column != 1 {
			t.Errorf("%q: error %q, want the procedural-unit refusal at 1:1 with %q", tc.sql, msg, tc.reason)
		}
	}
}
