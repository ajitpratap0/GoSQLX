// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestIndexAndPlanHints(t *testing.T) {
	for _, to := range []keywords.SQLDialect{pg, ms, my, mar, sl, ora, ch, sf, bq, rs} {
		if to != my {
			wantTranspiled(t, "SELECT * FROM users USE INDEX (ix) WHERE name = 'x'", my, to, "SELECT * FROM users WHERE name = 'x'")
		}
		if to != ms {
			wantTranspiled(t, "SELECT * FROM dbo.Orders o WITH (NOLOCK) JOIN dbo.Customers c WITH (NOLOCK) ON c.Id = o.CustomerId OPTION (RECOMPILE)", ms, to, "SELECT * FROM dbo.Orders o INNER JOIN dbo.Customers c ON c.Id = o.CustomerId")
		}
		if !mysqlFamily(to) {
			for _, sql := range []string{"INSERT LOW_PRIORITY IGNORE INTO t VALUES (1)", "UPDATE IGNORE t SET a=1", "DELETE IGNORE FROM t WHERE a=1"} {
				wantRefusal(t, sql, my, to, "IGNORE")
			}
		}
	}
	for _, from := range []keywords.SQLDialect{my, mar} {
		for _, hint := range []string{"USE INDEX (ix)", "FORCE INDEX (ix)", "IGNORE INDEX (ix)", "USE KEY (ix)"} {
			wantTranspiled(t, "SELECT * FROM t "+hint, from, pg, "SELECT * FROM t")
		}
		for _, tc := range []struct{ sql, want string }{
			{"SELECT * FROM t STRAIGHT_JOIN u ON u.id=t.id", "SELECT * FROM t INNER JOIN u ON u.id = t.id"},
			{"SELECT * FROM t STRAIGHT_JOIN u", "SELECT * FROM t CROSS JOIN u"},
			{"SELECT HIGH_PRIORITY STRAIGHT_JOIN * FROM t", "SELECT * FROM t"},
			{"INSERT LOW_PRIORITY INTO t VALUES (1)", "INSERT INTO t VALUES (1)"},
			{"INSERT HIGH_PRIORITY INTO t VALUES (1)", "INSERT INTO t VALUES (1)"},
			{"INSERT DELAYED INTO t VALUES (1)", "INSERT INTO t VALUES (1)"},
			{"DELETE QUICK FROM t WHERE id=2", "DELETE FROM t WHERE id = 2"},
			{"UPDATE LOW_PRIORITY t SET x=2", "UPDATE t SET x = 2"},
		} {
			wantTranspiled(t, tc.sql, from, pg, tc.want)
		}
	}
	for _, hint := range []string{"INDEXED BY ix", "NOT INDEXED"} {
		wantTranspiled(t, "SELECT * FROM t "+hint, sl, pg, "SELECT * FROM t")
	}
	for _, hint := range []string{"HASH", "LOOP", "MERGE", "REMOTE"} {
		wantTranspiled(t, "SELECT * FROM t INNER "+hint+" JOIN u ON t.i=u.i", ms, pg, "SELECT * FROM t INNER JOIN u ON t.i = u.i")
	}
	for _, hint := range []string{"WITH (NOLOCK, READUNCOMMITTED, READCOMMITTED, ROWLOCK, PAGLOCK, TABLOCK, INDEX(ix), FORCESEEK, FORCESCAN, NOEXPAND)", "(NOLOCK)", "(FORCESEEK)", "OPTION (HASH JOIN, MAXDOP 1, RECOMPILE)"} {
		wantTranspiled(t, "SELECT * FROM t "+hint, ms, pg, "SELECT * FROM t")
	}
}

func TestMaxRecursionHints(t *testing.T) {
	const sql = "SELECT * FROM t OPTION (RECOMPILE, MAXRECURSION 0)"
	for _, to := range []keywords.SQLDialect{pg, sl, ora, rs, sf} {
		wantTranspiled(t, sql, ms, to, "SELECT * FROM t")
	}
	for _, to := range []keywords.SQLDialect{my, mar, ch, bq} {
		wantRefusal(t, sql, ms, to, "MAXRECURSION 0")
	}
	for _, to := range []keywords.SQLDialect{pg, my, mar, sl, ora, ch, sf, bq, rs} {
		e := wantRefusal(t, "SELECT * FROM t OPTION (MAXRECURSION 50)", ms, to, "MAXRECURSION")
		if e != nil && !strings.Contains(e.Hint, "raises an error") {
			t.Errorf("missing depth warning in %v", e)
		}
	}
}

func TestTableLockHints(t *testing.T) {
	const read = "SELECT * FROM t"
	for _, to := range []keywords.SQLDialect{pg, my, mar, ora} {
		wantTranspiled(t, read+" WITH (ROWLOCK, UPDLOCK)", ms, to, read+" FOR UPDATE")
		wantTranspiled(t, read+" WITH (UPDLOCK, READPAST)", ms, to, read+" FOR UPDATE SKIP LOCKED")
		for _, hint := range []string{"READPAST", "XLOCK", "HOLDLOCK", "SERIALIZABLE", "REPEATABLEREAD", "SNAPSHOT", "NOWAIT", "TABLOCKX"} {
			wantRefusal(t, read+" WITH ("+hint+")", ms, to, hint)
		}
	}
	for _, to := range []keywords.SQLDialect{sl, ch, sf, bq, rs} {
		wantRefusal(t, read+" WITH (UPDLOCK)", ms, to, "UPDLOCK")
		wantRefusal(t, read+" WITH (UPDLOCK, READPAST)", ms, to, "READPAST")
	}
	for _, sql := range []string{
		read + " WITH (UPDLOCK) JOIN u ON t.a=u.a", read + " JOIN u WITH (UPDLOCK) ON t.a=u.a",
		read + " WITH (UPDLOCK), u", read + " WITH (UPDLOCK) UNION ALL SELECT * FROM u",
		"SELECT COUNT(*) FROM t WITH (UPDLOCK)", "SELECT DISTINCT a FROM t WITH (UPDLOCK)",
	} {
		wantRefusal(t, sql, ms, pg, "UPDLOCK")
	}
	_, err := Transpile("SELECT * FROM t WITH (XLOCK, READPAST) CROSS APPLY dbo.f(t.id) x OPTION (MAXRECURSION 7)", ms, pg)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 4 {
		t.Fatalf("wanted four independent refusals, got %v", err)
	}
	for _, name := range []string{"XLOCK", "READPAST", "dbo.f", "MAXRECURSION"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("missing %s in %v", name, err)
		}
	}
}
