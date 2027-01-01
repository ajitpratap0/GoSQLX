// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoverageSQLServerRefusesTranslation(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"ALTER TABLE t ADD PRIMARY KEY CLUSTERED (id ASC)", "CLUSTERED"},
		{"ALTER TABLE t ADD UNIQUE NONCLUSTERED (a DESC)", "NONCLUSTERED"},
		{"ALTER TABLE t ADD PRIMARY KEY (id) WITH (PAD_INDEX = OFF)", "PAD_INDEX"},
		{"CREATE TABLE t (id int PRIMARY KEY ON [PRIMARY])", "filegroup"},
		{"CREATE TABLE t (g uniqueidentifier ROWGUIDCOL NOT NULL)", "ROWGUIDCOL"},
		{"CREATE TABLE t (s xml COLUMN_SET FOR ALL_SPARSE_COLUMNS)", "COLUMN_SET"},
		{"CREATE TABLE t (c varchar(20) MASKED WITH (FUNCTION = 'email()'))", "MASKED"},
		{"CREATE TABLE t (c int, INDEX ix NONCLUSTERED (c))", "inline INDEX"},
		{"CREATE TABLE t (c int INDEX ix NONCLUSTERED)", "inline INDEX"},
		{"CREATE TABLE t (c int, INDEX ix CLUSTERED COLUMNSTORE)", "COLUMNSTORE"},
		{"CREATE TABLE t (c int PRIMARY KEY NONCLUSTERED HASH WITH (BUCKET_COUNT = 1024))", "HASH"},
		{"CREATE TABLE t (f varbinary(max) FILESTREAM NULL)", "FILESTREAM"},
		{"CREATE TABLE t (b varbinary(85) GENERATED ALWAYS AS SUSER_SID START HIDDEN)", "SUSER_SID"},
		{"CREATE TABLE e (CONSTRAINT ec CONNECTION (n1 TO n2)) AS EDGE", "CONNECTION"},
		{"ALTER TABLE t WITH CHECK CHECK CONSTRAINT ALL", "CHECK CONSTRAINT"},
		{"ALTER TABLE t ALTER COLUMN c int NOT NULL WITH (ONLINE = OFF)", "ONLINE"},
		{"ALTER TABLE t ALTER COLUMN c ADD MASKED WITH (FUNCTION = 'default()')", "MASKED"},
		{"ALTER TABLE t ALTER COLUMN c DROP MASKED", "MASKED"},
		{"ALTER TABLE t ALTER COLUMN c ADD SPARSE", "SPARSE"},
		{"ALTER TABLE t ADD c int DEFAULT 0 WITH VALUES", "WITH VALUES"},
		{"DROP INDEX i ON t WITH (ONLINE = ON)", "ONLINE"},
		{"SELECT a INTO b ON [PRIMARY] FROM c", "ON filegroup"},
		{"SELECT * FROM t (NOLOCK) AS a", "NOLOCK"},
		{"SELECT @a += 1", "+="},
		{"SELECT T.c.query('.') FROM @x.nodes('/Root/row') AS T(c)", "XML nodes()"},
		{"SELECT * FROM OPENROWSET(BULK 'file.csv', FORMAT = 'CSV') WITH (region varchar(100), n int 2) AS r", "OPENROWSET WITH"},
		{"SELECT * FROM n1, e FOR PATH AS e1, n2 FOR PATH AS n3 WHERE MATCH(SHORTEST_PATH(n1(-(e1)->n3)+))", "SHORTEST_PATH"},
		{"SELECT d.*, p.s FROM PREDICT(MODEL = @m, DATA = dbo.t AS d) WITH (s float) AS p", "PREDICT"},
		{"DELETE t OUTPUT deleted.a INTO @x (a) OUTPUT deleted.b", "OUTPUT INTO followed by OUTPUT"},
		{"CREATE PRIMARY XML INDEX px ON t (x)", "PRIMARY XML INDEX"},
		{"CREATE XML INDEX sx ON t (x) USING XML INDEX px FOR PATH", "XML INDEX"},
		{"CREATE SPATIAL INDEX si ON t (g) USING GEOMETRY_GRID WITH (BOUNDING_BOX = (0, 0, 500, 200))", "SPATIAL INDEX"},
		{"BEGIN CONVERSATION TIMER (@h) TIMEOUT = 120", "BEGIN CONVERSATION TIMER"},
		{"COPY INTO dbo.t FROM 'https://x.blob.core.windows.net/c/t.csv' WITH (FILE_TYPE = 'CSV', FIRSTROW = 2)", "COPY INTO"},

		{"UPDATE t WITH (ROWLOCK) SET a = 1", "ROWLOCK"},
		{"DELETE FROM t WITH (READPAST) WHERE a = 1", "READPAST"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dBigQuery, dRedshift, dClickHouse, dGeneric} {
				got, err := Transpile(tc.sql, dSQLServer, to)
				if err == nil || !strings.Contains(err.Error(), tc.name) {
					t.Errorf("to %s: SQL %q, error %v; want refusal naming %q", to, got, err, tc.name)
				}
			}
		})
	}
}
