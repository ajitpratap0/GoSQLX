// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDMLResults(t *testing.T) {
	const insert = "INSERT INTO users (email) VALUES ('r') RETURNING id, created_at"
	const output = "INSERT INTO users (email) OUTPUT INSERTED.id, INSERTED.created_at VALUES ('r')"
	for _, c := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{pg, sl, "DELETE FROM t a USING u b WHERE b.id = a.id RETURNING a.id", "DELETE FROM t AS a WHERE EXISTS (SELECT 1 FROM u b WHERE b.id = a.id) RETURNING id"},
		{ms, sl, "UPDATE a SET x = b.x OUTPUT INSERTED.x FROM t a JOIN u b ON b.id = a.id", "UPDATE t AS a SET x = b.x FROM u b WHERE b.id = a.id RETURNING t.x"},
		{ms, sl, "DELETE a OUTPUT DELETED.id FROM t a JOIN u b ON b.id = a.id", "DELETE FROM t AS a WHERE EXISTS (SELECT 1 FROM u b WHERE b.id = a.id) RETURNING id"},
		{pg, ms, "DELETE FROM t a USING u b WHERE b.id = a.id RETURNING a.id, b.x", "DELETE a OUTPUT DELETED.id, b.x FROM t a INNER JOIN u b ON b.id = a.id"},
		{pg, ms, "UPDATE t a SET x = 1 WHERE a.i = 5 RETURNING a.x", "UPDATE a SET x = 1 OUTPUT INSERTED.x FROM t a WHERE a.i = 5"},
		{pg, ms, "INSERT INTO t AS a (x) VALUES (1) RETURNING a.id", "INSERT INTO t (x) OUTPUT INSERTED.id VALUES (1)"},
		{pg, ms, `INSERT INTO t (x) VALUES (1) RETURNING "New ID", x + 1 AS v`, "INSERT INTO t (x) OUTPUT INSERTED.[New ID], INSERTED.x + 1 AS v VALUES (1)"},
		{ms, pg, "UPDATE t SET x = 1 OUTPUT INSERTED.[New ID], inserted.x + 1 AS v", `UPDATE t SET x = 1 RETURNING "New ID", x + 1 AS v`},
		{pg, ms, insert, output}, {ms, sl, output, insert}, {ms, mar, output, insert},
		{sl, ms, "UPDATE users SET name = 'x' WHERE id = 2 RETURNING *", "UPDATE users SET name = 'x' OUTPUT INSERTED.* WHERE id = 2"},
		{mar, ms, "DELETE FROM t WHERE id = 1 RETURNING id + 1 AS k", "DELETE FROM t OUTPUT DELETED.id + 1 AS k WHERE id = 1"},
		{pg, ms, "INSERT INTO t (x) SELECT a FROM u RETURNING t.id, ABS(x)", "INSERT INTO t (x) OUTPUT INSERTED.id, ABS(INSERTED.x) SELECT a FROM u"},
		{ms, pg, "INSERT INTO dbo.Orders (Total) OUTPUT INSERTED.Id VALUES (1)", "INSERT INTO dbo.Orders (Total) VALUES (1) RETURNING Id"},
		{ms, sl, "DELETE FROM dbo.Sessions OUTPUT DELETED.* WHERE Id < 5", "DELETE FROM dbo.Sessions WHERE Id < 5 RETURNING *"},
		{ms, mar, "DELETE FROM t OUTPUT deleted.id WHERE id = 2", "DELETE FROM t WHERE id = 2 RETURNING id"},
		{ms, pg, "UPDATE a SET x = b.y OUTPUT INSERTED.x, b.y FROM t a JOIN u b ON a.id = b.id", "UPDATE t a SET x = b.y FROM u b WHERE a.id = b.id RETURNING a.x, b.y"},
		{pg, ms, "UPDATE t a SET x = b.y FROM u b WHERE a.id = b.id RETURNING a.x, b.y", "UPDATE a SET x = b.y OUTPUT INSERTED.x, b.y FROM t a INNER JOIN u b ON a.id = b.id"},
		{pg, ms, "DELETE FROM t RETURNING (SELECT MAX(u.i) FROM u), id", "DELETE FROM t OUTPUT (SELECT MAX(u.i) FROM u), DELETED.id"},
		{ms, pg, "UPDATE TOP (2) t SET x = 3 OUTPUT INSERTED.x", "UPDATE t SET x = 3 WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM t LIMIT 2) RETURNING x"},
		{ms, pg, "WITH changed AS (DELETE FROM t OUTPUT DELETED.id) SELECT id FROM changed", "WITH changed AS (DELETE FROM t RETURNING id) SELECT id FROM changed"},
	} {
		wantTranspiled(t, c.sql, c.from, c.to, c.want)
	}
	for _, to := range []keywords.SQLDialect{my, sf, ch, dRedshift, dBigQuery, ora} {
		wantRefusal(t, insert, pg, to, "RETURNING")
		wantRefusal(t, output, ms, to, "OUTPUT")
	}
	wantRefusal(t, "DELETE FROM t a USING u b WHERE b.id = a.id RETURNING b.id", pg, sl, "RETURNING b.id")
	wantRefusal(t, "UPDATE a SET x = b.x OUTPUT b.x FROM t a JOIN u b ON b.id = a.id", ms, sl, "OUTPUT b.x")
	wantRefusal(t, "INSERT INTO t OUTPUT INSERTED.i INTO dest VALUES (1)", ms, pg, "OUTPUT ... INTO")
	wantRefusal(t, "UPDATE a SET x = b.x OUTPUT id FROM t a JOIN u b ON b.id = a.id", ms, pg, "unqualified column id")
	wantRefusal(t, "UPDATE t SET x = 3 OUTPUT DELETED.x", ms, pg, "DELETED.x")
	wantRefusal(t, "UPDATE t SET x = 3 OUTPUT INSERTED.x", ms, mar, "UPDATE OUTPUT")
	wantRefusal(t, "DELETE FROM t USING u WHERE t.id = u.id RETURNING t.id", pg, mar, "RETURNING")
	wantRefusal(t, "DELETE FROM t OUTPUT DELETED.id INTO log_ids", ms, sl, "OUTPUT ... INTO")
	wantRefusal(t, "UPDATE t SET x = u.x FROM u WHERE t.id = u.id RETURNING id", pg, ms, "RETURNING unqualified")
	wantRefusal(t, "WITH changed AS (DELETE FROM t RETURNING id) SELECT id FROM changed", pg, ms, "inside WITH")
	_, err := Transpile("UPDATE TOP (1) PERCENT t SET x = 1 OUTPUT DELETED.x, DELETED.y", ms, pg)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 3 {
		t.Errorf("expected three independent refusals, got %v", err)
	}
}
