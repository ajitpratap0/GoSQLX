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
