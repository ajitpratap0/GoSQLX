// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDMLLimits(t *testing.T) {
	const del = "DELETE FROM carts WHERE user_id = 5 ORDER BY id LIMIT 10"
	const upd = "UPDATE jobs SET state = 'x' WHERE state = 'y' LIMIT 100"
	for _, c := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{my, ms, "UPDATE jobs j SET j.a = 1 WHERE j.b = 2 LIMIT 4", "UPDATE TOP (4) j SET a = 1 FROM jobs j WHERE j.b = 2"},
		{ms, pg, "UPDATE TOP (2) a SET x = 1 FROM t a WHERE a.i = 3", "UPDATE t a SET x = 1 WHERE (a.tableoid, a.ctid) IN (SELECT a.tableoid, a.ctid FROM t a WHERE a.i = 3 LIMIT 2)"},
		{my, sl, "DELETE FROM jobs j WHERE j.i = 2 ORDER BY j.i LIMIT 3", "DELETE FROM jobs AS j WHERE j._rowid_ IN (SELECT j._rowid_ FROM jobs j WHERE j.i = 2 ORDER BY j.i LIMIT 3)"},
		{mar, pg, "DELETE FROM t ORDER BY a LIMIT 2 RETURNING id", "DELETE FROM t WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM t ORDER BY a NULLS FIRST LIMIT 2) RETURNING id"},
		{my, pg, del, "DELETE FROM carts WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM carts WHERE user_id = 5 ORDER BY id NULLS FIRST LIMIT 10)"},
		{mar, sl, del, "DELETE FROM carts WHERE _rowid_ IN (SELECT _rowid_ FROM carts WHERE user_id = 5 ORDER BY id LIMIT 10)"},
		{my, ora, del, "DELETE FROM carts WHERE ROWID IN (SELECT ROWID FROM carts WHERE user_id = 5 ORDER BY id NULLS FIRST FETCH FIRST 10 ROWS ONLY)"},
		{my, ms, del, "WITH limited AS (SELECT TOP (10) * FROM carts WHERE user_id = 5 ORDER BY id) DELETE FROM limited"},
		{my, ms, upd, "UPDATE TOP (100) jobs SET state = 'x' WHERE state = 'y'"},
		{my, pg, upd, "UPDATE jobs SET state = 'x' WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM jobs WHERE state = 'y' LIMIT 100)"},
		{ms, my, "UPDATE TOP (100) jobs SET state = 'x' WHERE state = 'y'", upd},
		{ms, mar, "DELETE TOP (0) FROM t", "DELETE FROM t LIMIT 0"},
		{ms, ora, "UPDATE TOP (2) t SET a = 0", "UPDATE t SET a = 0 WHERE ROWID IN (SELECT ROWID FROM t FETCH FIRST 2 ROWS ONLY)"},
		{ms, sl, "DELETE TOP (2) FROM t", "DELETE FROM t WHERE _rowid_ IN (SELECT _rowid_ FROM t LIMIT 2)"},
		{my, ms, "DELETE FROM t LIMIT 4", "DELETE TOP (4) FROM t"},
		{my, ms, "UPDATE jobs j SET state = j.id WHERE j.id > 0 ORDER BY j.id LIMIT 8", "WITH limited AS (SELECT TOP (8) * FROM jobs j WHERE j.id > 0 ORDER BY j.id) UPDATE limited SET state = limited.id"},
		{my, pg, "UPDATE jobs j SET j.a = 1 WHERE j.b = 2 ORDER BY j.id DESC LIMIT 4", "UPDATE jobs j SET a = 1 WHERE (j.tableoid, j.ctid) IN (SELECT j.tableoid, j.ctid FROM jobs j WHERE j.b = 2 ORDER BY j.id DESC NULLS LAST LIMIT 4)"},
		{my, ms, "DELETE FROM t WHERE id IN (SELECT id FROM limited) ORDER BY id LIMIT 1", "WITH limited2 AS (SELECT TOP (1) * FROM t WHERE id IN (SELECT id FROM limited) ORDER BY id) DELETE FROM limited2"},
		{my, ms, "DELETE FROM limited ORDER BY id LIMIT 1", "WITH limited2 AS (SELECT TOP (1) * FROM limited ORDER BY id) DELETE FROM limited2"},
	} {
		wantTranspiled(t, c.sql, c.from, c.to, c.want)
	}
	for _, to := range []keywords.SQLDialect{sf, dBigQuery, dRedshift, ch} {
		wantRefusal(t, del, my, to, "ORDER BY / LIMIT")
		wantRefusal(t, "DELETE TOP (5) FROM t", ms, to, "TOP")
	}
	wantRefusal(t, "DELETE TOP (10) PERCENT FROM t", ms, pg, "TOP PERCENT")
	wantRefusal(t, "UPDATE TOP (1.5) t SET x = 2", ms, my, "TOP")
	wantRefusal(t, "UPDATE t SET x = 1 ORDER BY i", my, ms, "ORDER BY / LIMIT")
	wantRefusal(t, "UPDATE TOP (3) a SET x = b.x FROM t a JOIN u b ON a.i = b.i", ms, pg, "TOP with a join")
}
