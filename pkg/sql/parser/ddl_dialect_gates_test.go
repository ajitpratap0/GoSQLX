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

// gateDialects is the column order of the acceptance masks in
// TestDDLDialectGates: generic, postgresql, mysql, mariadb, sqlserver,
// oracle, sqlite, snowflake, bigquery, redshift, clickhouse.
var gateDialects = []keywords.SQLDialect{
	keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL,
	keywords.DialectMariaDB, keywords.DialectSQLServer, keywords.DialectOracle,
	keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectBigQuery,
	keywords.DialectRedshift, keywords.DialectClickHouse,
}

// TestDDLDialectGates pins, for each DDL and utility form added since
// v1.18 (origin/main a99a9e1a), the dialects whose parser accepts it. A mask
// has one character per gateDialects column: '1' accepts, '.' rejects. main
// is the acceptance of origin/main; want must keep every '1' of main (a form
// main accepted is never rejected) and otherwise follows the engines: the
// live PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, Oracle 23ai,
// ClickHouse and SQLite servers, and the Snowflake, Redshift and BigQuery
// documentation. The generic dialect accepts every form.
func TestDDLDialectGates(t *testing.T) {
	cases := []struct {
		sql, main, want string
	}{
		{"CREATE TABLE t (a INT) DISTSTYLE KEY DISTKEY(a) SORTKEY(a)", "...........", "1........1."},
		{"CREATE TABLE t (a INT) DISTSTYLE EVEN", "...........", "1........1."},
		{"CREATE TABLE t (a INT) DISTKEY(a)", "...........", "1........1."},
		{"CREATE TABLE t (a INT) SORTKEY(a)", "...........", "1........1."},
		{"CREATE TABLE t (a INT) COMPOUND SORTKEY(a)", "...........", "1........1."},
		{"CREATE TABLE t (a INT) INTERLEAVED SORTKEY(a)", "...........", "1........1."},
		{"CREATE TABLE t (a INT) SORTKEY AUTO", "...........", "1........1."},
		{"CREATE TABLE t (a INT) BACKUP NO", "...........", "1........1."},
		{"CREATE TABLE t (a INT) ENCODE AUTO", "...........", "1........1."},
		{"CREATE TABLE t (a INT) CACHE", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) COMPRESS FOR OLTP", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) COMPRESS BASIC", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) ROW STORE COMPRESS ADVANCED", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) STORAGE (INITIAL 64K)", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) ORGANIZATION EXTERNAL (TYPE ORACLE_LOADER DEFAULT DIRECTORY d LOCATION ('f.csv')) REJECT LIMIT UNLIMITED", "...........", "1....1....."},
		{"CREATE TABLE t (a CLOB) LOB (a) STORE AS SECUREFILE", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) READ ONLY", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) READ WRITE", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) PAGE_COMPRESSED=1", "...........", "1..1......."},
		{"CREATE TABLE t (a INT) PAGE_COMPRESSED=1 PAGE_COMPRESSION_LEVEL=9", "...........", "1..1......."},
		{"CREATE TABLE t (a INT) ENCRYPTED=NO", "...........", "1..1......."},
		{"CREATE TABLE t (a INT) ENCRYPTED=YES ENCRYPTION_KEY_ID=2", "...........", "1..1......."},
		{"CREATE TABLE t (a INT) ENCRYPTION_KEY_ID=1", "...........", "1..1......."},
		{"CREATE PRIVATE TEMPORARY TABLE ora$ptt_t (a INT) ON COMMIT PRESERVE DEFINITION", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) ON COMMIT DROP DEFINITION", "...........", "1....1....."},
		{"CREATE TABLE t (a INT) ON [PRIMARY]", "...........", "....1......"},
		{"CREATE TABLE t (a INT) ON \"PRIMARY\"", "...........", "....1......"},
		{"CREATE TABLE t (a INT) TEXTIMAGE_ON fg", "...........", "....1......"},
		{"CREATE INDEX i ON t (a) IGNORED", "...........", "1..1......."},
		{"CREATE INDEX i ON t (a) NOT IGNORED", "...........", "1..1......."},
		{"CREATE CLUSTERED COLUMNSTORE INDEX cci ON t", "...........", "1...1......"},
		{"CREATE CLUSTERED COLUMNSTORE INDEX cci ON t (a)", "...........", "1...1......"},
		{"CREATE NONCLUSTERED COLUMNSTORE INDEX i ON t (a)", "...........", "1...1......"},
		{"CREATE COLUMNSTORE INDEX i ON t (a)", "...........", "1...1......"},
		{"CREATE INDEX i ON t (a) LOCAL (PARTITION p1, PARTITION p2)", "...........", "1....1....."},
		{"CREATE INDEX i ON t (a) GLOBAL PARTITION BY RANGE (a) (PARTITION p1 VALUES LESS THAN (MAXVALUE))", "...........", "1....1....."},
		{"CREATE INDEX i ON t (a) ON fg", "...........", "....1......"},
		{"CREATE VIEW v WITH SCHEMABINDING AS SELECT a FROM dbo.t", "...........", "1...1......"},
		{"CREATE VIEW v WITH ENCRYPTION, VIEW_METADATA AS SELECT a FROM t", "...........", "1...1......"},
		{"CREATE VIEW v AS SELECT a FROM t WITH NO SCHEMA BINDING", "...........", "1........1."},
		{"CREATE EDITIONABLE VIEW v AS SELECT a FROM t", "...........", "1....1....."},
		{"CREATE OR REPLACE NONEDITIONABLE VIEW v AS SELECT a FROM t", "...........", "1....1....."},
		{"CREATE EDITIONING VIEW v AS SELECT a FROM t", "...........", "1....1....."},
		// EDITIONABLE before the verbatim kinds keeps main's acceptance:
		// PACKAGE is Oracle only, the others parse in every dialect.
		{"CREATE EDITIONABLE PACKAGE p AS PROCEDURE x; END p;", ".....1.....", ".....1....."},
		{"CREATE OR REPLACE NONEDITIONABLE PACKAGE BODY p AS PROCEDURE x IS BEGIN NULL; END; END p;", ".....1.....", ".....1....."},
		{"CREATE EDITIONABLE PROCEDURE p AS BEGIN NULL; END;", "11111111111", "11111111111"},
		{"CREATE EDITIONABLE SYNONYM s FOR t", "11111111111", "11111111111"},
		{"CREATE VIEW v COMMENT='x' AS SELECT a FROM t", "...........", "1......1..."},
		{"CREATE VIEW v COPY GRANTS AS SELECT a FROM t", "...........", "1......1..."},
		{"CREATE VIEW v CHANGE_TRACKING = TRUE AS SELECT a FROM t", "...........", "1......1..."},
		{"CREATE MATERIALIZED VIEW mv COMMENT='x' AS SELECT a FROM t", "...........", "1......1..."},
		{"CREATE MATERIALIZED VIEW mv CLUSTER BY (a) AS SELECT a FROM t", "...........", "1......1..."},
		{"CREATE VIEW v AS VALUES (1)", "...........", "11.1..1...."},
		{"CREATE VIEW v AS SELECT a FROM t WITH READ ONLY CONSTRAINT c", "...........", "1....1....."},
		{"CREATE VIEW v AS SELECT a FROM t WITH CHECK OPTION CONSTRAINT c", "...........", "1....1....."},
		{"CREATE MATERIALIZED VIEW mv REFRESH FAST START WITH SYSDATE NEXT SYSDATE + 1 AS SELECT a FROM t", "...........", "1....1....."},
		{"CREATE MATERIALIZED VIEW LOG ON t", "...........", "1....1....."},
		{"ALTER TABLE t SET UNUSED COLUMN a", "11..1..1.1.", "11..11.1.1."},
		{"ALTER TABLE t SET UNUSED (a, b)", "11..1..1.1.", "11..11.1.1."},
		{"ALTER TABLE t DROP UNUSED COLUMNS", "...........", "1....1....."},
		{"ALTER TABLE t WAIT 5 ADD COLUMN b INT", "...........", "1..1......."},
		{"ALTER TABLE t NOWAIT ADD COLUMN b INT", "...........", "1..1......."},
		{"ALTER TABLE t ALTER (COLUMN a SET DATA TYPE INT)", "...........", "1......1..."},
		{"ALTER TABLE t MODIFY (a SET DATA TYPE INT)", "...........", "1......1..."},
		{"ALTER TABLE t ADD DEFAULT 0 FOR a", "...........", "1...1......"},
		{"ALTER TABLE t ADD CONSTRAINT df DEFAULT 0 FOR a", "...........", "1...1......"},
		{"ALTER TABLE t ADD EXCLUDE USING gist (a WITH =)", "...........", ".1........."},
		{"ALTER TABLE t ADD CONSTRAINT ex EXCLUDE USING gist (a WITH &&)", "...........", ".1........."},
		{"ALTER TABLE t DROP INDEX ix", "1.11......1", "1.111.....1"},
		{"ALTER TABLE t ALTER COLUMN a TYPE text COLLATE \"C\"", "...........", "11........."},
		{"ALTER TABLE t ALTER COLUMN a SET DATA TYPE text COLLATE \"C\"", "...........", "11........."},
		{"ALTER TABLE t MERGE PARTITIONS p1, p2 INTO PARTITION p3", "...........", "1....1....."},
		{"ALTER TABLE t APPEND FROM s", "...........", "1........1."},
		{"ALTER SYSTEM SET work_mem = '1MB'", "1....1....1", "11...1....1"},
		{"ALTER SYSTEM FLUSH SHARED_POOL", "1....1....1", "11...1....1"},
		{"ALTER PACKAGE p COMPILE", "...........", "1....1....."},
		{"ALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY (a) INCLUDE (b)", "...........", "11........."},
		{"ALTER TABLE t ADD CONSTRAINT u UNIQUE (a) NO INHERIT", "...........", "11........."},
		{"CREATE TABLE c (id, v) AS SELECT 1, 2", "......1....", "11...111.1."},
		{"CREATE TABLE c (id, v) AS SELECT a, b FROM t", "......1....", "11...111.1."},
		{"CREATE TABLE c AS TABLE t", "...........", ".11......1."},
		{"CREATE TABLE c AS TABLE t WITH NO DATA", "...........", ".1.......1."},
		{"TRUNCATE ONLY t", "...........", "11........."},
		{"TRUNCATE TABLE ONLY t", "...........", "11........."},
		{"TRUNCATE TABLE IF EXISTS t", "...........", "1......1..1"},
		{"TRUNCATE IF EXISTS t", "...........", "1......1..1"},
		{"CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) SUBPARTITIONS 2 (PARTITION p0 VALUES LESS THAN (10))", "...........", "1.11.1....."},
		{"CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (10) (SUBPARTITION s0, SUBPARTITION s1))", "...........", "1.11.1....."},
		{"CREATE TEMPORARY SEQUENCE s", "11..1111111", "11.11111111"},
		{"CREATE TABLE t (a INT SPARSE NULL)", "...........", "....1.1...."},
		{"CREATE TABLE t (a TEXT COMPRESSED)", "...........", "...1..1...."},
		{"CREATE TABLE t (a TEXT COMPRESSED=zlib)", "...........", "...1......."},
		{"CREATE TABLE t (a DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL)", "...........", "....1......"},
		{"CREATE TABLE t (a INT REFERENCES p(a) MATCH FULL)", "...........", "1111..11..."},
		{"CREATE TABLE t (a INT REFERENCES p(a) MATCH SIMPLE)", "...........", "1111..11..."},
		{"CREATE TABLE t (a INT, FOREIGN KEY (a) REFERENCES p(a) MATCH FULL)", "...........", "1111..11..."},
		{"CREATE TABLE t (a INT, FOREIGN KEY (a) REFERENCES p(a) MATCH PARTIAL ON DELETE CASCADE)", "...........", "1111..11..."},
		{"CREATE TABLE t (a INT DEFAULT ON NULL 0)", "...........", "1....1....."},
		{"CREATE TABLE t (a INT, s DATETIME2, e DATETIME2, PERIOD FOR SYSTEM_TIME (s, e))", "...1.......", "...11......"},
		{"CREATE TABLE t (a INT, EXCLUDE USING gist (a WITH =))", "...........", ".1........."},
		{"CREATE TABLE t (a INT PRIMARY KEY ASC)", "...........", "......1...."},
		{"CREATE TABLE t (a INT, CONSTRAINT pk PRIMARY KEY (a) USING INDEX TABLESPACE x)", "...........", ".1...1....."},
		{"CREATE TABLE t (a INT, CONSTRAINT pk PRIMARY KEY (a) ENABLE VALIDATE)", "...........", ".....1....."},
		{"CREATE TABLE t (a INT CHECK (a > 0) NOT ENFORCED)", "...........", "..1........"},
		{"CREATE TABLE t (a INT, CHECK (a > 0) NOT ENFORCED)", "...........", "..1........"},
		{"CREATE TABLE t (a INT, CHECK (a > 0) NO INHERIT)", "...........", ".1........."},
		{"CREATE TABLE t (a INT, CHECK (a > 0) NOT VALID)", "...........", ".1........."},
		{"CREATE TABLE t (a INT, PRIMARY KEY (a) INCLUDE (b))", "...........", ".1........."},
		{"CREATE TABLE t (a INT, PRIMARY KEY (a) WITH (fillfactor = 70))", "...........", ".1..1......"},
		{"CREATE TABLE t (a INT, PRIMARY KEY (a) ON CONFLICT REPLACE)", "...........", "......1...."},
		{"CREATE TABLE t (a INT NOT NULL ON CONFLICT IGNORE)", "...........", "......1...."},
		{"CREATE TABLE t (a INT, PRIMARY KEY (a) ON fg)", "...........", "....1......"},
		{"CREATE TABLE t (a INT, UNIQUE KEY (a) USING BTREE COMMENT 'x')", "...........", "..11......."},
		{"CREATE TABLE t (a INT, PRIMARY KEY (a WITHOUT OVERLAPS))", "...........", ".1.1......."},
		{"CREATE TABLE t (a INT) AS NODE", "...........", "....1......"},
		{"CREATE TABLE t (a INT) AS EDGE", "...........", "....1......"},
		{"CREATE TABLE t (LIKE s INCLUDING ALL)", ".111.....1.", "1111.....1."},
		// Snowflake: https://docs.snowflake.com/en/sql-reference/constraints-properties
		{"CREATE TABLE t (a INT DEFERRABLE)", ".1...11..1.", "11...111.1."},
		{"CREATE TABLE t (a INT UNIQUE DEFERRABLE INITIALLY DEFERRED)", ".1...11..1.", "11...111.1."},
		{"CREATE TABLE t (a INT, UNIQUE (a) DEFERRABLE INITIALLY DEFERRED)", ".1...11..1.", "11...111.1."},
		{"CREATE TABLE t (a INT, CONSTRAINT pk PRIMARY KEY USING INDEX ix)", "...........", ".1........."},
		{"CREATE TABLE t (a INT) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.h))", "...........", "1...1......"},
		{"CREATE TABLE t (a whatever kind)", "...........", "......1...."},
		{"FETCH 100 FROM c", "....1......", "11..1....1."},
		{"FETCH NEXT FROM c", "....1......", "11..1....1."},
		{"MOVE FORWARD 5 IN c", "...........", "11.......1."},
		{"CLOSE c", "....1......", "11..1....1."},
		{"CLOSE ALL", "....1......", "11..1....1."},
		{"SECURITY LABEL ON TABLE t IS 'x'", "...........", "11........."},
		{"IMPORT FOREIGN SCHEMA s FROM SERVER x INTO y", "...........", "11........."},
		{"REASSIGN OWNED BY a TO c", "...........", "11.......1."},
		{"START REPLICA", "...........", "1.11......."},
		{"STOP REPLICA", "...........", "1.11......."},
		{"START SLAVE", "...........", "1.11......."},
		{"STOP ALL SLAVES", "...........", "1.11......."},
		{"START GROUP_REPLICATION", "...........", "1.11......."},
		{"CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'h'", "...........", "1.11......."},
		{"CHANGE MASTER TO MASTER_HOST = 'h'", "...........", "1.11......."},
		{"BINLOG 'abc'", "...........", "1.11......."},
		{"CACHE INDEX t IN k", "...........", "1.11......."},
		{"SHUTDOWN", "...........", "1.111......"},
		{"RESTORE DATABASE d FROM DISK = 'x' WITH REPLACE", "...........", "1...1.....1"},
		{"RECONFIGURE", "...........", "1...1......"},
		{"ENABLE TRIGGER tr ON t", "...........", "1...1......"},
		{"DISABLE TRIGGER ALL ON DATABASE", "...........", "1...1......"},
		{"RESTORE TABLE t FROM Disk('backups', '1.zip')", "...........", "1...1.....1"},
		{"AUDIT SELECT ON t", "...........", "1....1....."},
		{"NOAUDIT SELECT ON t", "...........", "1....1....."},
		{"UNLOAD ('select 1') TO 's3://b/p' IAM_ROLE 'r'", "...........", "1........1."},
		{"EXPORT DATA OPTIONS (uri = 'gs://b/*') AS SELECT 1", "...........", "1.......1.."},
		{"ASSERT 1 = 1", "...........", "1.......1.."},
		{"UNSET x", "...........", "1......1..."},
		{"CREATE STORAGE INTEGRATION s TYPE = EXTERNAL_STAGE", "...........", "1......1..."},
		{"DROP STORAGE INTEGRATION s", "...........", "1......1..."},
		{"EXPLAIN FOR CONNECTION 12", "...........", "1.11......."},
		{"DESC orders status", "...........", "1.11......."},
		{"DESCRIBE FILE FORMAT f", "...........", "1......1..1"},
		{"UNDROP TABLE t", "1......1...", "1......1..1"},
		{"UNDROP TABLE t UUID 'x'", "1......1...", "1......1..1"},
		{"START TRANSACTION", "1111...1.1.", "1111...1.11"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			if len(tc.main) != len(gateDialects) || len(tc.want) != len(gateDialects) {
				t.Fatalf("mask length: main %q want %q", tc.main, tc.want)
			}
			got := make([]byte, len(gateDialects))
			for i, d := range gateDialects {
				if tc.main[i] == '1' && tc.want[i] != '1' {
					t.Errorf("%s: want rejects a form origin/main accepted", d)
				}
				got[i] = '.'
				tree, err := ParseWithDialect(tc.sql, d)
				if err == nil {
					got[i] = '1'
					ast.ReleaseAST(tree)
				}
			}
			if string(got) != tc.want {
				t.Errorf("accepted in %s, want %s (generic pg my ma ms or sl sf bq rs ch)", got, tc.want)
			}
		})
	}
}

// TestSpecDialectSlots checks that every dialect has its own slot in the
// per-dialect option spec tables, below the slot of a parser without a
// dialect, so a new alterDialects bit cannot share or overflow a slot.
func TestSpecDialectSlots(t *testing.T) {
	seen := make(map[int]keywords.SQLDialect)
	for _, d := range keywords.AllDialects() {
		p := NewParser(WithDialect(string(d)))
		mask := p.alterMask()
		slot := specSlot(mask)
		if d == keywords.DialectGeneric {
			if mask != dialectAll || slot != specDialectSlots-1 {
				t.Errorf("generic: mask %#x slot %d, want dialectAll and slot %d", mask, slot, specDialectSlots-1)
			}
			continue
		}
		if mask == dialectAll || mask&(mask-1) != 0 {
			t.Errorf("%s: mask %#x is not a single dialect bit", d, mask)
			continue
		}
		if slot < 0 || slot >= specDialectSlots-1 {
			t.Errorf("%s: slot %d outside [0, %d)", d, slot, specDialectSlots-1)
			continue
		}
		if alterDialects(1)<<slot != mask {
			t.Errorf("%s: slot %d does not map back to mask %#x", d, slot, mask)
		}
		if prev, dup := seen[slot]; dup {
			t.Errorf("%s and %s share slot %d", prev, d, slot)
		}
		seen[slot] = d
	}
	if len(seen) != specDialectSlots-1 {
		t.Errorf("%d dialects use a slot, want specDialectSlots-1 = %d", len(seen), specDialectSlots-1)
	}
}
