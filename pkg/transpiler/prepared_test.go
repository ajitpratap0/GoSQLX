// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestPreparedStatements pins the SQL-level prepared-statement commands
// (#1043). MySQL writes PREPARE s FROM 'text', EXECUTE s [USING @v, ...] and
// DEALLOCATE PREPARE s; PostgreSQL and Redshift write PREPARE s [(types)] AS
// statement, EXECUTE s [(values)] and DEALLOCATE [PREPARE] s | ALL. Checked
// live on PostgreSQL 17 and MySQL 8.4: each engine rejects the other's
// PREPARE, EXECUTE with values and (MySQL) DEALLOCATE without PREPARE, and
// accepts EXECUTE s and DEALLOCATE PREPARE s from the other. The other
// targets have no such SQL commands (SQL Server EXECUTE s runs a stored
// procedure). Each statement is kept only where it means the same; generic
// keeps it as written.
func TestPreparedStatements(t *testing.T) {
	type row struct {
		from keywords.SQLDialect
		sql  string
		kept []keywords.SQLDialect // targets that keep it as written
		want string                // substring of the refusal elsewhere
	}
	rows := []row{
		{my, "PREPARE s FROM 'SELECT 1'", []keywords.SQLDialect{mar, gen}, "MySQL PREPARE (prepared statement)"},
		{my, "EXECUTE s", []keywords.SQLDialect{mar, gen, pg, rs}, "MySQL EXECUTE (prepared statement)"},
		{my, "EXECUTE s USING @a, @b", []keywords.SQLDialect{mar, gen}, "MySQL EXECUTE (prepared statement)"},
		{my, "DEALLOCATE PREPARE s", []keywords.SQLDialect{mar, gen, pg, rs}, "MySQL DEALLOCATE (prepared statement)"},
		{mar, "PREPARE s FROM 'SELECT ?'", []keywords.SQLDialect{my, gen}, "MariaDB PREPARE (prepared statement)"},
		{pg, "PREPARE s AS SELECT 1", []keywords.SQLDialect{rs, gen}, "PostgreSQL PREPARE (prepared statement)"},
		{pg, "PREPARE s (int) AS SELECT $1", []keywords.SQLDialect{rs, gen}, "PostgreSQL PREPARE (prepared statement)"},
		{pg, "EXECUTE s", []keywords.SQLDialect{rs, gen, my, mar}, "PostgreSQL EXECUTE (prepared statement)"},
		{pg, "EXECUTE s (1)", []keywords.SQLDialect{rs, gen}, "PostgreSQL EXECUTE (prepared statement)"},
		{pg, "DEALLOCATE s", []keywords.SQLDialect{rs, gen}, "PostgreSQL DEALLOCATE (prepared statement)"},
		{pg, "DEALLOCATE PREPARE s", []keywords.SQLDialect{rs, gen, my, mar}, "PostgreSQL DEALLOCATE (prepared statement)"},
		{pg, "DEALLOCATE ALL", []keywords.SQLDialect{rs, gen}, "PostgreSQL DEALLOCATE (prepared statement)"},
		{rs, "PREPARE s AS SELECT 1", []keywords.SQLDialect{pg, gen}, "Redshift PREPARE (prepared statement)"},
	}
	for _, r := range rows {
		for _, to := range allParamTargets {
			if to == r.from {
				continue
			}
			out, uc := transpileOutcome(t, r.sql, r.from, to)
			kept := false
			for _, k := range r.kept {
				kept = kept || k == to
			}
			if kept {
				if uc != nil || out != r.sql {
					t.Errorf("%s->%s %q = (%q, %v), want it kept", r.from, to, r.sql, out, uc)
				}
				continue
			}
			if uc == nil || uc.Output || !strings.Contains(uc.Error(), r.want) || uc.Pos.Line != 1 || uc.Pos.Column != 1 {
				t.Errorf("%s->%s %q = (%q, %v), want a rewrite refusal at the statement containing %q", r.from, to, r.sql, out, uc, r.want)
			}
		}
	}
	// The reason names the target's own syntax.
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{my, pg, "PREPARE s FROM 'SELECT 1'", "postgresql writes PREPARE name [(types)] AS statement"},
		{pg, my, "PREPARE s AS SELECT 1", "mysql writes PREPARE name FROM 'statement'"},
		{my, pg, "EXECUTE s USING @a", "postgresql passes values as EXECUTE name (values)"},
		{pg, my, "EXECUTE s (1)", "mysql passes values as EXECUTE name USING @variables"},
		{pg, my, "DEALLOCATE s", "mysql writes DEALLOCATE PREPARE name"},
		{my, ms, "EXECUTE s", "sqlserver has no SQL-level prepared statements"},
	} {
		_, uc := transpileOutcome(t, tc.sql, tc.from, tc.to)
		if uc == nil || !strings.Contains(uc.Error(), tc.want) {
			t.Errorf("%s->%s %q: %v, want %q", tc.from, tc.to, tc.sql, uc, tc.want)
		}
	}
}
