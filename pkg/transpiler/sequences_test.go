// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSequenceForms(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dOracle, dPostgres, `SELECT "sch"."Seq".NEXTVAL, a.s.currval FROM dual`, `SELECT nextval('"sch"."Seq"'), currval('a.s')`},
		{dOracle, dSQLServer, "SELECT s.NEXTVAL FROM dual", "SELECT NEXT VALUE FOR s"},
		{dSnowflake, dPostgres, "SELECT app.s.NEXTVAL", "SELECT nextval('app.s')"},
		{dPostgres, dOracle, `SELECT nextval('Demo."My.Seq"'), currval('foo')`, `SELECT demo."My.Seq".NEXTVAL, foo.CURRVAL FROM DUAL`},
		{dPostgres, dMariaDB, `SELECT nextval('app."Seq"'), currval('app.s')`, "SELECT NEXT VALUE FOR app.`Seq`, LASTVAL(app.s)"},
		{dPostgres, dSQLServer, `SELECT nextval('Demo."My.Seq"')`, "SELECT NEXT VALUE FOR demo.[My.Seq]"},
		{dPostgres, dSnowflake, "SELECT nextval('s')", "SELECT s.NEXTVAL"},
		{dSQLServer, dPostgres, "SELECT NEXT VALUE FOR [dbo].[Order.Seq]", `SELECT nextval('dbo."Order.Seq"')`},
		{dSQLServer, dMariaDB, "SELECT NEXT VALUE FOR dbo.s", "SELECT NEXT VALUE FOR dbo.s"},
		{dMariaDB, dOracle, "SELECT PREVIOUS VALUE FOR sch.seq, LASTVAL(s)", "SELECT sch.seq.CURRVAL, s.CURRVAL FROM DUAL"},
		{dMariaDB, dPostgres, "SELECT NEXT VALUE FOR s, LASTVAL(s), PREVIOUS VALUE FOR t", "SELECT nextval('s'), currval('s'), currval('t')"},
		{dMariaDB, dSQLServer, "SELECT NEXTVAL(s)", "SELECT NEXT VALUE FOR s"},
		{dPostgres, dSQLServer, "INSERT INTO t VALUES (nextval('s')),(nextval('s'))", "INSERT INTO t VALUES (NEXT VALUE FOR s), (NEXT VALUE FOR s)"},
		{dMySQL, dPostgres, "SELECT nextval('q')", "SELECT nextval('q')"},
		{dPostgres, dSQLite, `SELECT "nextval"('q')`, `SELECT "nextval"('q')`},
		{dPostgres, dMySQL, "SELECT x.nextval FROM x", "SELECT x.nextval FROM x"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

func TestSequenceRefusals(t *testing.T) {
	for _, to := range []keywords.SQLDialect{dMySQL, dSQLite, dBigQuery, dRedshift, dClickHouse} {
		wantRefusal(t, "SELECT nextval('q')", dPostgres, to, "nextval()")
		wantRefusal(t, "SELECT s.CURRVAL FROM dual", dOracle, to, "CURRVAL")
		wantRefusal(t, "SELECT NEXT VALUE FOR s", dMariaDB, to, "NEXT VALUE FOR")
	}
	for _, to := range []keywords.SQLDialect{dSnowflake, dSQLServer} {
		wantRefusal(t, "SELECT currval('q')", dPostgres, to, "currval")
		wantRefusal(t, "SELECT s.CURRVAL FROM dual", dOracle, to, "CURRVAL")
		wantRefusal(t, "SELECT PREVIOUS VALUE FOR s", dMariaDB, to, "PREVIOUS VALUE FOR")
	}
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql, why string
	}{
		{dPostgres, dOracle, "SELECT nextval('S'), nextval('s')", "nextval"},
		{dOracle, dPostgres, "SELECT s.NEXTVAL, S.NEXTVAL FROM dual", "NEXTVAL"},
		{dSQLServer, dMariaDB, "SELECT NEXT VALUE FOR s, NEXT VALUE FOR s", "NEXT VALUE FOR"},
		{dMariaDB, dSQLServer, "SELECT NEXTVAL(s), NEXT VALUE FOR s", "NEXT VALUE FOR"},
		{dPostgres, dOracle, "SELECT nextval(x) FROM t", "nextval"},
		{dPostgres, dOracle, "SELECT nextval('a; DROP TABLE t')", "nextval"},
		{dPostgres, dOracle, `SELECT nextval('"broken')`, "nextval"},
	} {
		wantRefusal(t, tc.sql, tc.from, tc.to, tc.why)
	}
	_, err := Transpile("SELECT nextval('a'), currval('b')", dPostgres, dSQLite)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 2 {
		t.Errorf("expected two sequence refusals, got %v", err)
	}
}
