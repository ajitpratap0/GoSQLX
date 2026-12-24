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

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Cursor, replication, backup and administration statements are kept as
// written in the dialects that have them, and are rejected elsewhere.
func TestParser_AdminUtilityStatements(t *testing.T) {
	pg, my, ma := keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB
	ms, ora, ch := keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectClickHouse
	sf, bq, rs := keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift
	gen := keywords.DialectGeneric
	runUtilityCases(t, []utilityCase{
		// Cursors (PostgreSQL, Redshift, no dialect).
		{pg, "FETCH 100 FROM c; CLOSE c", []string{tUtil, tUtil}},
		{pg, "FETCH NEXT FROM c", []string{tUtil}},
		{pg, "MOVE FORWARD 5 IN c", []string{tUtil}},
		{pg, "CLOSE ALL", []string{tUtil}},
		{rs, "FETCH FORWARD 10 FROM c", []string{tUtil}},
		{gen, "FETCH NEXT FROM c; CLOSE c", []string{tUtil, tUtil}},
		{pg, "FETCH", nil},
		{pg, "CLOSE", nil},
		{my, "FETCH NEXT FROM c", nil},
		{ora, "CLOSE c", nil},
		{my, "MOVE FORWARD 1 IN c", nil},
		// PostgreSQL administration.
		{pg, "SECURITY LABEL ON TABLE t IS 'x'", []string{tUtil}},
		{pg, "SECURITY LABEL FOR selinux ON COLUMN t.c IS NULL", []string{tUtil}},
		{pg, "IMPORT FOREIGN SCHEMA s FROM SERVER x INTO y", []string{tUtil}},
		{pg, "REASSIGN OWNED BY a, b TO c", []string{tUtil}},
		{pg, "SECURITY", nil},
		{my, "SECURITY LABEL ON TABLE t IS 'x'", nil},
		{my, "IMPORT FOREIGN SCHEMA s FROM SERVER x INTO y", nil},
		// MySQL and MariaDB replication and administration.
		{my, "START REPLICA", []string{tUtil}},
		{my, "START REPLICA UNTIL SOURCE_LOG_FILE = 'f', SOURCE_LOG_POS = 4", []string{tUtil}},
		{my, "STOP REPLICA", []string{tUtil}},
		{my, "START GROUP_REPLICATION", []string{tUtil}},
		{my, "CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'h'", []string{tUtil}},
		{my, "CHANGE REPLICATION FILTER REPLICATE_DO_DB = (d)", []string{tUtil}},
		{my, "BINLOG 'abc'", []string{tUtil}},
		{my, "CACHE INDEX t IN k", []string{tUtil}},
		{my, "SHUTDOWN", []string{tUtil}},
		{ma, "START SLAVE", []string{tUtil}},
		{ma, "STOP SLAVE", []string{tUtil}},
		{ma, "STOP ALL SLAVES", []string{tUtil}},
		{ma, "CHANGE MASTER TO MASTER_HOST = 'h'", []string{tUtil}},
		{ma, "SHUTDOWN", []string{tUtil}},
		{pg, "START SLAVE", nil},
		{pg, "CHANGE MASTER TO MASTER_HOST = 'h'", nil},
		{pg, "SHUTDOWN", nil},
		{my, "START", nil},
		{my, "CHANGE", nil},
		{my, "START REPLICA\nSELECT 1", nil}, // no ';' between statements
		// SQL Server.
		{ms, "RESTORE DATABASE d FROM DISK = 'x' WITH REPLACE", []string{tUtil}},
		{ms, "RESTORE FILELISTONLY FROM DISK = 'x'", []string{tUtil}},
		{ms, "RECONFIGURE", []string{tUtil}},
		{ms, "RECONFIGURE WITH OVERRIDE", []string{tUtil}},
		{ms, "ENABLE TRIGGER t ON x", []string{tUtil}},
		{ms, "DISABLE TRIGGER ALL ON DATABASE", []string{tUtil}},
		{ms, "SHUTDOWN WITH NOWAIT", []string{tUtil}},
		// ... which also end where the next statement starts, without a ';'.
		{ms, "RECONFIGURE\nSELECT 1", []string{tUtil, tSel}},
		{ms, "DISABLE TRIGGER t ON x\nSELECT 1", []string{tUtil, tSel}},
		{ms, "RESTORE DATABASE d FROM DISK = 'x'\nSELECT 1", []string{tUtil, tSel}},
		{ms, "PRINT 'a'\nRECONFIGURE\nPRINT 'b'", []string{"*ast.PrintStatement", tUtil, "*ast.PrintStatement"}},
		{ms, "ALTER TABLE t DISABLE TRIGGER x\nSELECT 1", []string{"*ast.AlterStatement", tSel}},
		{pg, "RECONFIGURE", nil},
		{my, "RESTORE DATABASE d FROM DISK = 'x'", nil},
		// ClickHouse, Oracle, Redshift, BigQuery, Snowflake.
		{ch, "RESTORE TABLE t FROM Disk('backups', '1.zip')", []string{tUtil}},
		{ch, "BACKUP TABLE t TO Disk('backups', '1.zip')", []string{tUtil}},
		{ora, "AUDIT SELECT ON t", []string{tUtil}},
		{ora, "NOAUDIT SELECT ON t", []string{tUtil}},
		{pg, "AUDIT SELECT ON t", nil},
		{rs, "UNLOAD ('select 1') TO 's3://b/p' IAM_ROLE 'r'", []string{tUtil}},
		{pg, "UNLOAD ('select 1') TO 's3://b/p'", nil},
		{bq, "EXPORT DATA OPTIONS (uri = 'gs://b/*') AS SELECT 1", []string{tUtil}},
		{bq, "ASSERT 1 = 1", []string{tUtil}},
		{pg, "ASSERT 1 = 1", nil},
		{sf, "UNSET x", []string{tUtil}},
		{sf, "CREATE STORAGE INTEGRATION s TYPE = EXTERNAL_STAGE", []string{tUtil}},
		{sf, "CREATE NOTIFICATION INTEGRATION s TYPE = QUEUE", []string{tUtil}},
		{sf, "CREATE API INTEGRATION s API_PROVIDER = aws_api_gateway", []string{tUtil}},
		{sf, "DROP STORAGE INTEGRATION s", []string{tUtil}},
		// MySQL EXPLAIN FOR CONNECTION and DESC table column.
		{my, "EXPLAIN FOR CONNECTION 12", []string{tUtil}},
		{my, "EXPLAIN FOR CONNECTION x", nil},
		{my, "DESC orders status", []string{"*ast.DescribeStatement"}},
		{ma, "DESCRIBE orders 'wild%'", []string{"*ast.DescribeStatement"}},
		{my, "DESC orders", []string{"*ast.DescribeStatement"}},
		{sf, "DESCRIBE FILE FORMAT f", []string{"*ast.DescribeStatement"}},
		{sf, "DESC USER u", []string{"*ast.DescribeStatement"}},
		{sf, "DESCRIBE STORAGE INTEGRATION s", []string{"*ast.DescribeStatement"}},
		{sf, "DESC table", []string{"*ast.DescribeStatement"}},
		{my, "DESC user", []string{"*ast.DescribeStatement"}},
	})
}

func TestParser_DescribeFilterAndKind(t *testing.T) {
	cases := []struct {
		dialect      keywords.SQLDialect
		sql          string
		table, kind  string
		filter, text string
	}{
		{keywords.DialectMySQL, "DESC orders status", "orders", "", "status", "DESC orders status"},
		{keywords.DialectMariaDB, "DESCRIBE orders 'wild%'", "orders", "", "'wild%'", "DESCRIBE orders 'wild%'"},
		{keywords.DialectSnowflake, "DESCRIBE FILE FORMAT my_fmt", "my_fmt", "FILE FORMAT", "", "DESCRIBE FILE FORMAT my_fmt"},
		{keywords.DialectSnowflake, "desc user u1", "u1", "USER", "", "desc USER u1"},
		{keywords.DialectMySQL, "DESC user", "user", "", "", "DESC user"},
		{keywords.DialectMySQL, "DESC user status", "user", "", "status", "DESC user status"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			stmt := utilParseOne(t, tc.dialect, tc.sql)
			d, ok := stmt.(*ast.DescribeStatement)
			if !ok {
				t.Fatalf("got %T, want *ast.DescribeStatement", stmt)
			}
			if d.TableName != tc.table || d.ObjectKind != tc.kind || d.Filter != tc.filter {
				t.Errorf("table=%q kind=%q filter=%q, want %q %q %q", d.TableName, d.ObjectKind, d.Filter, tc.table, tc.kind, tc.filter)
			}
		})
	}
}

// Utility statements keep their text and kind.
func TestParser_AdminUtilityKindAndText(t *testing.T) {
	cases := []struct {
		dialect    keywords.SQLDialect
		sql, kind  string
		wantSQLOut string
	}{
		{keywords.DialectPostgreSQL, "FETCH 100 FROM c", "FETCH", "FETCH 100 FROM c"},
		{keywords.DialectMySQL, "START REPLICA", "START", "START REPLICA"},
		{keywords.DialectMariaDB, "CHANGE MASTER TO MASTER_HOST='h'", "CHANGE", "CHANGE MASTER TO MASTER_HOST = 'h'"},
		{keywords.DialectMySQL, "EXPLAIN FOR CONNECTION 12", "EXPLAIN", "EXPLAIN FOR CONNECTION 12"},
		{keywords.DialectSnowflake, "CREATE STORAGE INTEGRATION s TYPE=EXTERNAL_STAGE", "CREATE STORAGE INTEGRATION", "CREATE STORAGE INTEGRATION s TYPE = EXTERNAL_STAGE"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			u, ok := utilParseOne(t, tc.dialect, tc.sql).(*ast.UtilityStatement)
			if !ok {
				t.Fatalf("not a UtilityStatement")
			}
			if u.Kind != tc.kind {
				t.Errorf("kind = %q, want %q", u.Kind, tc.kind)
			}
		})
	}
}

// A GO line is the batch separator, never the name of a transaction.
func TestParser_TSQLTransactionBeforeGO(t *testing.T) {
	ms := keywords.DialectSQLServer
	for _, sql := range []string{
		"COMMIT TRANSACTION\nGO\n",
		"COMMIT TRAN\nGO",
		"ROLLBACK TRANSACTION\nGO\nSELECT 1",
		"BEGIN TRANSACTION\nGO",
		"BEGIN TRAN\nGO 2",
		"SAVE TRANSACTION sp\nGO",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, ms)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if _, ok := tree.Statements[0].(*ast.TransactionStatement); !ok {
				t.Fatalf("first statement is %T, want a transaction", tree.Statements[0])
			}
			if tree.Statements[0].(*ast.TransactionStatement).Savepoint == "GO" {
				t.Fatal("GO taken as a name")
			}
		})
	}
	// A transaction named go on the same line stays a name.
	tree, err := ParseWithDialect("BEGIN TRAN [go]\nGO", ms)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ast.ReleaseAST(tree)
}

func TestParser_PragmaOperands(t *testing.T) {
	lite := keywords.DialectSQLite
	cases := []struct {
		sql, want string
	}{
		{"PRAGMA cache_size = -64000", "PRAGMA cache_size = -64000"},
		{"PRAGMA cache_size = +5", "PRAGMA cache_size = +5"},
		{"PRAGMA x = -1.5", "PRAGMA x = -1.5"},
		{"PRAGMA x(-1)", "PRAGMA x(-1)"},
		{"PRAGMA table_info('customers')", "PRAGMA table_info('customers')"},
		{"PRAGMA table_info(customers)", "PRAGMA table_info(customers)"},
		{"PRAGMA journal_mode = 'wal'", "PRAGMA journal_mode = 'wal'"},
		{"PRAGMA journal_mode = WAL", "PRAGMA journal_mode = WAL"},
		{"PRAGMA x = 1e3", "PRAGMA x = 1e3"},
		{"PRAGMA x = 0x10", "PRAGMA x = 0x10"},
		{"PRAGMA t = 'it''s'", "PRAGMA t = 'it''s'"},
		{"PRAGMA x = ''", "PRAGMA x = ''"},
		{"PRAGMA x('')", "PRAGMA x('')"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			stmt := utilParseOne(t, lite, tc.sql)
			if _, ok := stmt.(*ast.PragmaStatement); !ok {
				t.Fatalf("got %T", stmt)
			}
			if got := utilSQLOf(t, stmt); got != tc.want {
				t.Errorf("SQL() = %q, want %q", got, tc.want)
			}
		})
	}
}
