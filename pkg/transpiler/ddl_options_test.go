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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileRefusesOneEngineDDLOptions pins the follow-up to #1041: a
// CREATE TABLE / CREATE INDEX / ALTER TABLE option or storage clause that the
// target engine rejects, or reads differently, is refused at the option
// instead of being copied. Every row was run on the live target engine
// (PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQL Server, Oracle 23ai,
// ClickHouse, SQLite 3.54) with the SQL v1.18.2 and origin/main printed, and
// the engine rejected it (or, where noted, read it differently).
func TestTranspileRefusesOneEngineDDLOptions(t *testing.T) {
	refused := []struct {
		sql      string
		from, to keywords.SQLDialect
		name     string // a word of UnsupportedConstructError.Construct
		col      int    // the column of the refusal, 0 to skip the check
	}{
		// Oracle physical attributes (ORA-00922 elsewhere is a syntax error).
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, pg, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, my, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, mar, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, ms, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, sl, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10", ora, ch, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) PCTUSED 40", ora, pg, "PCTUSED", 25},
		{"CREATE TABLE c (id INT) INITRANS 2", ora, ms, "INITRANS", 25},
		{"CREATE TABLE c (id INT) LOGGING", ora, my, "LOGGING", 25},
		{"CREATE TABLE c (id INT) NOLOGGING", ora, pg, "NOLOGGING", 25},
		{"CREATE TABLE c (id INT) PARALLEL 4", ora, pg, "PARALLEL", 25},
		{"CREATE TABLE c (id INT) NOPARALLEL", ora, ms, "NOPARALLEL", 25},
		{"CREATE TABLE c (id INT) CACHE", ora, pg, "CACHE", 25},
		{"CREATE TABLE c (id INT) STORAGE (INITIAL 64K)", ora, pg, "STORAGE", 25},
		{"CREATE TABLE c (id INT) COMPRESS FOR OLTP", ora, my, "COMPRESS FOR", 25},
		{"CREATE TABLE c (id INT) PCTFREE 10 NOLOGGING", ora, pg, "PCTFREE", 25},
		{"CREATE TABLE c (id INT) TABLESPACE users", ora, pg, "TABLESPACE", 25},
		{"CREATE TABLE c (id INT) TABLESPACE users", ora, mar, "TABLESPACE", 25},
		{"CREATE TABLE c (id INT) TABLESPACE users", ora, ms, "TABLESPACE", 25},
		{"CREATE INDEX i ON t (c) ONLINE", ora, pg, "ONLINE", 25},
		{"CREATE INDEX i ON t (c) ONLINE", ora, my, "ONLINE", 25},
		{"CREATE INDEX i ON t (c) ONLINE", ora, ms, "ONLINE", 25},
		{"CREATE INDEX i ON t (c) PARALLEL 4", ora, my, "PARALLEL", 25},
		{"CREATE INDEX i ON t (c) NOLOGGING", ora, pg, "NOLOGGING", 25},
		{"CREATE INDEX i ON t (c) REVERSE", ora, pg, "REVERSE", 25},
		{"CREATE INDEX i ON t (c) COMPRESS", ora, mar, "COMPRESS", 25},
		{"CREATE INDEX i ON t (c) TABLESPACE users", ora, ms, "TABLESPACE", 25},
		// MySQL InnoDB options that MariaDB 11 rejects (ER 1911 unknown
		// option) or ignores (TABLESPACE), and engines a default MariaDB
		// server does not load.
		{"CREATE TABLE c (id INT) COMPRESSION='zlib'", my, mar, "COMPRESSION", 25},
		{"CREATE TABLE c (id INT) ENCRYPTION='N'", my, mar, "ENCRYPTION", 25},
		{"CREATE TABLE c (id INT) ENGINE=InnoDB ENCRYPTION='N'", my, mar, "ENCRYPTION", 39},
		{"CREATE TABLE c (id INT) TABLESPACE innodb_system", my, mar, "TABLESPACE", 25},
		{"CREATE TABLE c (id INT) ENGINE=ARCHIVE", my, mar, "ENGINE=ARCHIVE", 25},
		{"ALTER TABLE t COMPRESSION='zlib'", my, mar, "COMPRESSION", 15},
		// MySQL options to engines outside the family.
		{"CREATE TABLE c (id INT) ENGINE=InnoDB", my, pg, "MySQL table option", 25},
		{"CREATE TABLE c (id INT) AUTO_INCREMENT=100", my, ora, "MySQL table option", 25},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE", my, pg, "ALGORITHM", 25},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE", my, ora, "ALGORITHM", 25},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE", my, ms, "ALGORITHM", 25},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE", my, sl, "ALGORITHM", 25},
		{"CREATE INDEX i ON t (c) LOCK=NONE", my, pg, "LOCK", 25},
		{"CREATE INDEX i ON t (c) KEY_BLOCK_SIZE=8", my, pg, "KEY_BLOCK_SIZE", 25},
		{"CREATE INDEX i ON t (c) USING BTREE", my, pg, "USING", 25},
		{"ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INPLACE", my, pg, "ALGORITHM", 33},
		{"ALTER TABLE t ADD COLUMN c INT, LOCK=NONE", my, ora, "LOCK", 33},
		{"ALTER TABLE t ENGINE=InnoDB", my, pg, "ENGINE", 15},
		{"ALTER TABLE t ENGINE=Memory", my, ch, "ENGINE", 15},
		// MariaDB-only options and values to MySQL 8.4 (ER 1064 / 1286 /
		// 1273 / 1800).
		{"CREATE TABLE c (id INT) PAGE_COMPRESSED=1", mar, my, "PAGE_COMPRESSED", 25},
		{"CREATE TABLE c (id INT) PAGE_COMPRESSED=1 PAGE_COMPRESSION_LEVEL=6", mar, my, "PAGE_COMPRESSED", 25},
		{"CREATE TABLE c (id INT) ENGINE=Aria TRANSACTIONAL=1", mar, my, "ENGINE=Aria", 25},
		{"CREATE TABLE c (id INT) TRANSACTIONAL=1", mar, my, "TRANSACTIONAL", 25},
		{"CREATE TABLE c (id INT) PAGE_CHECKSUM=1", mar, my, "PAGE_CHECKSUM", 25},
		{"CREATE TABLE c (id INT) ENCRYPTION_KEY_ID=1", mar, my, "ENCRYPTION_KEY_ID", 25},
		{"CREATE TABLE c (id INT) ENCRYPTED=NO", mar, my, "ENCRYPTED", 25},
		{"CREATE TABLE c (id INT) ROW_FORMAT=PAGE", mar, my, "ROW_FORMAT=PAGE", 25},
		{"CREATE TABLE c (id INT) COLLATE=utf8mb4_uca1400_ai_ci", mar, my, "COLLATE", 25},
		{"CREATE INDEX i ON t (c) ALGORITHM=NOCOPY", mar, my, "ALGORITHM=NOCOPY", 25},
		{"ALTER TABLE t ADD COLUMN c INT, ALGORITHM=NOCOPY", mar, my, "ALGORITHM=NOCOPY", 33},
		{"CREATE TABLE c (id INT) WITH SYSTEM VERSIONING", mar, my, "SYSTEM VERSIONING", 0},
		// SQL Server storage clauses.
		{"CREATE TABLE c (id INT) WITH (DATA_COMPRESSION = PAGE)", ms, pg, "DATA_COMPRESSION", 25},
		{"CREATE TABLE c (id INT) WITH (DATA_COMPRESSION = PAGE)", ms, my, "DATA_COMPRESSION", 25},
		{"CREATE TABLE c (id INT) ON [PRIMARY]", ms, pg, "ON", 25},
		{"CREATE TABLE c (id INT) ON [PRIMARY]", ms, ora, "ON", 25},
		{"CREATE TABLE c (id INT, b VARCHAR(MAX)) TEXTIMAGE_ON [PRIMARY]", ms, pg, "TEXTIMAGE_ON", 41},
		{"CREATE INDEX i ON t (c) WITH (ONLINE = ON)", ms, pg, "ONLINE", 25},
		{"CREATE INDEX i ON t (c) WITH (DATA_COMPRESSION = PAGE)", ms, pg, "DATA_COMPRESSION", 25},
		{"CREATE INDEX i ON t (c) ON [PRIMARY]", ms, ora, "ON", 25},
		// PostgreSQL storage parameters, tablespaces, inheritance and
		// declarative partitioning.
		{"CREATE TABLE c (id INT) WITH (fillfactor=70)", pg, ms, "fillfactor", 25},
		{"CREATE TABLE c (id INT) WITH (fillfactor=70)", pg, my, "fillfactor", 25},
		{"CREATE TABLE c (id INT) WITH (fillfactor=70)", pg, ora, "fillfactor", 25},
		{"CREATE TABLE c (id INT) TABLESPACE pg_default", pg, ora, "TABLESPACE", 25},
		{"CREATE TABLE c (id INT) TABLESPACE pg_default", pg, mar, "TABLESPACE", 25},
		{"CREATE TABLE c (id INT) WITHOUT OIDS", pg, my, "WITHOUT OIDS", 25},
		{"CREATE TABLE c (id INT) USING heap", pg, my, "USING", 25},
		{"CREATE TEMPORARY TABLE c (id INT) ON COMMIT DROP", pg, ora, "ON COMMIT DROP", 35},
		{"CREATE TABLE c (id INT) INHERITS (p)", pg, my, "INHERITS", 0},
		{"CREATE TABLE c (id INT) INHERITS (p)", pg, ora, "INHERITS", 0},
		{"CREATE TABLE c (id INT) INHERITS (p)", pg, ms, "INHERITS", 0},
		{"CREATE TABLE c (id INT) INHERITS (p)", pg, sl, "INHERITS", 0},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, my, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, mar, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, ora, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, ms, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, sl, "PARTITION BY", 0},
		// MySQL and Oracle accept a bare HASH key but make a one-partition
		// table; PostgreSQL makes a parent that accepts no rows.
		{"CREATE TABLE c (id INT) PARTITION BY HASH (id)", pg, my, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY HASH (id)", pg, ora, "PARTITION BY", 0},
		{"CREATE TABLE c PARTITION OF p FOR VALUES IN (1)", pg, my, "PARTITION OF", 0},
		{"CREATE UNLOGGED TABLE c (id INT)", pg, my, "UNLOGGED", 0},
		{"CREATE UNLOGGED TABLE c (id INT)", pg, ora, "UNLOGGED", 0},
		{"CREATE INDEX i ON t (c) WITH (fillfactor=70)", pg, my, "fillfactor", 25},
		{"CREATE INDEX i ON t (c) WITH (fillfactor=70)", pg, ora, "fillfactor", 25},
		{"CREATE INDEX i ON t (c) TABLESPACE pg_default", pg, ora, "TABLESPACE", 25},
		{"CREATE INDEX i ON t (c) NULLS NOT DISTINCT", pg, ms, "NULLS NOT DISTINCT", 25},
		{"CREATE INDEX i ON t (c) INCLUDE (b)", pg, my, "INCLUDE", 0},
		{"CREATE INDEX i ON t (c) INCLUDE (b)", pg, ora, "INCLUDE", 0},
		{"CREATE INDEX i ON t USING btree (c)", pg, my, "USING", 0},
		{"CREATE INDEX CONCURRENTLY i ON t (c)", pg, my, "CONCURRENTLY", 0},
		// Partition clauses of the MySQL family outside it (PostgreSQL
		// rejects the definitions; Oracle's LIST and KEY forms differ).
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10))", my, pg, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY LINEAR HASH (id) PARTITIONS 4", my, ora, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT, d DATE) PARTITION BY RANGE COLUMNS (d) (PARTITION p0 VALUES LESS THAN ('2024-01-01'))", my, ora, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT, r VARCHAR(2)) PARTITION BY LIST (r) (PARTITION p0 VALUES ('a'))", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (id INT) PARTITION BY KEY (id) PARTITIONS 4", mar, ora, "PARTITION BY", 0},
		// Oracle partitioning that MySQL and MariaDB reject: HASH and RANGE
		// take one integer expression there (MySQL 8.4 and MariaDB 11.8:
		// ER 1064 for HASH (a, b)), and every PRIMARY KEY and UNIQUE key
		// must include the partition column (ER 1503). Oracle accepts all of
		// these, so the key's type and the table's keys must be known.
		{"CREATE TABLE c (r VARCHAR2(10)) PARTITION BY HASH (r) PARTITIONS 4", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (r VARCHAR(10)) PARTITION BY HASH (r) PARTITIONS 4", ora, mar, "PARTITION BY", 0},
		{"CREATE TABLE c (n NUMBER(10)) PARTITION BY HASH (n) PARTITIONS 4", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (d DATE) PARTITION BY RANGE (d) (PARTITION p0 VALUES LESS THAN (10), PARTITION p1 VALUES LESS THAN (MAXVALUE))", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (a INT, b INT) PARTITION BY HASH (a, b) PARTITIONS 4", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (a INT, b INT) PARTITION BY RANGE (a, b) (PARTITION p0 VALUES LESS THAN (10, 10))", ora, mar, "PARTITION BY", 0},
		{"CREATE TABLE c (a INT) PARTITION BY HASH (b) PARTITIONS 4", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (a INT, b INT PRIMARY KEY) PARTITION BY HASH (a) PARTITIONS 4", ora, my, "PARTITION BY", 0},
		{"CREATE TABLE c (a INT, b INT, CONSTRAINT u UNIQUE (b)) PARTITION BY HASH (a) PARTITIONS 4", ora, mar, "PARTITION BY", 0},
		// SQLite table options.
		{"CREATE TABLE c (id INT) STRICT", sl, pg, "STRICT", 25},
		{"CREATE TABLE c (id INT PRIMARY KEY) WITHOUT ROWID", sl, my, "WITHOUT ROWID", 37},
		// Snowflake table options.
		{"CREATE TABLE c (id INT) CLUSTER BY (id)", sf, pg, "CLUSTER BY", 25},
		{"CREATE TABLE c (id INT) DATA_RETENTION_TIME_IN_DAYS=1", sf, my, "DATA_RETENTION_TIME_IN_DAYS", 25},
		// Temporary tables. Oracle has no session temporary table (ORA-14459
		// missing GLOBAL keyword) and SQL Server names one #t (Msg 343). A
		// global temporary table keeps its definition only on Oracle;
		// PostgreSQL ignores GLOBAL and drops the table with the session.
		{"CREATE TEMPORARY TABLE c (a INT) ON COMMIT DELETE ROWS", pg, ora, "TEMPORARY", 0},
		{"CREATE TEMPORARY TABLE c (a INT)", pg, ora, "TEMPORARY", 0},
		{"CREATE TEMPORARY TABLE c (a INT)", my, ora, "TEMPORARY", 0},
		{"CREATE TEMP TABLE c (a INT)", sl, ora, "TEMP", 0},
		{"CREATE TEMPORARY TABLE c (a INT)", my, ms, "TEMPORARY", 0},
		{"CREATE TEMP TABLE c (a INT)", pg, ms, "TEMP", 0},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT)", pg, ora, "GLOBAL TEMPORARY", 0},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT) ON COMMIT PRESERVE ROWS", ora, pg, "GLOBAL TEMPORARY", 0},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT)", ora, my, "GLOBAL TEMPORARY", 0},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT)", ora, ch, "GLOBAL TEMPORARY", 0},
		{"CREATE PRIVATE TEMPORARY TABLE ora$ptt_c (a INT)", ora, pg, "PRIVATE TEMPORARY", 0},
		{"CREATE TRANSIENT TABLE c (a INT)", sf, pg, "TRANSIENT", 0},
		// DROP TEMPORARY TABLE is MySQL, MariaDB and ClickHouse; DROP INDEX
		// CONCURRENTLY is PostgreSQL's.
		{"DROP TEMPORARY TABLE c", my, pg, "DROP TEMPORARY", 0},
		{"DROP TEMPORARY TABLE c", my, ora, "DROP TEMPORARY", 0},
		{"DROP TEMPORARY TABLE c", mar, sl, "DROP TEMPORARY", 0},
		{"DROP INDEX CONCURRENTLY i", pg, ms, "CONCURRENTLY", 0},
		{"DROP INDEX CONCURRENTLY i", pg, sl, "CONCURRENTLY", 0},
	}
	for _, tc := range refused {
		uc := wantRefusal(t, tc.sql, tc.from, tc.to, tc.name)
		if uc == nil {
			continue
		}
		if tc.col > 0 && (uc.Pos.Line != 1 || uc.Pos.Column != tc.col) {
			t.Errorf("%s -> %s %q: refused at %d:%d; want the option at 1:%d", tc.from, tc.to, tc.sql,
				uc.Pos.Line, uc.Pos.Column, tc.col)
		}
	}
}

// TestTranspileKeepsSharedDDLOptions pins the options the target engine
// accepted with the same meaning, and the exact translations.
func TestTranspileKeepsSharedDDLOptions(t *testing.T) {
	kept := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"CREATE TABLE c (id INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4", my, mar, "CREATE TABLE c (id INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"},
		{"CREATE TABLE c (id INT) COLLATE=utf8mb4_0900_ai_ci", my, mar, "CREATE TABLE c (id INT) COLLATE=utf8mb4_0900_ai_ci"},
		{"CREATE TABLE c (id INT) ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=8", my, mar, "CREATE TABLE c (id INT) ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=8"},
		{"CREATE TABLE c (id INT) AUTO_INCREMENT=100 COMMENT='x'", my, mar, "CREATE TABLE c (id INT) AUTO_INCREMENT=100 COMMENT='x'"},
		{"CREATE TABLE c (id INT) ENGINE=MEMORY", mar, my, "CREATE TABLE c (id INT) ENGINE=MEMORY"},
		{"CREATE TABLE c (id INT) ENGINE=InnoDB ROW_FORMAT=DYNAMIC", mar, my, "CREATE TABLE c (id INT) ENGINE=InnoDB ROW_FORMAT=DYNAMIC"},
		{"CREATE TABLE c (id INT) COLLATE=utf8mb4_general_ci", mar, my, "CREATE TABLE c (id INT) COLLATE=utf8mb4_general_ci"},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE LOCK=NONE", my, mar, "CREATE INDEX i ON t (c) ALGORITHM=INPLACE LOCK=NONE"},
		{"CREATE INDEX i ON t (c) ALGORITHM=INPLACE", mar, my, "CREATE INDEX i ON t (c) ALGORITHM=INPLACE"},
		{"ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INSTANT", mar, my, "ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INSTANT"},
		{"ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INPLACE, LOCK=NONE", my, mar, "ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INPLACE, LOCK=NONE"},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10))", my, mar,
			"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10))"},
		// Plain HASH and integer RANGE partitioning reads the same on Oracle.
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10), PARTITION p1 VALUES LESS THAN (MAXVALUE))", my, ora,
			"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10), PARTITION p1 VALUES LESS THAN (MAXVALUE))"},
		{"CREATE TABLE c (id INT) PARTITION BY HASH (id) PARTITIONS 4", mar, ora, "CREATE TABLE c (id INT) PARTITION BY HASH (id) PARTITIONS 4"},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10))", ora, my,
			"CREATE TABLE c (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10))"},
		{"CREATE TABLE c (id INT) PARTITION BY HASH (id) PARTITIONS 4", ora, mar, "CREATE TABLE c (id INT) PARTITION BY HASH (id) PARTITIONS 4"},
		{"CREATE TABLE c (a INTEGER, b INT, PRIMARY KEY (a, b)) PARTITION BY HASH (a) PARTITIONS 4", ora, my,
			"CREATE TABLE c (a INTEGER, b INT, PRIMARY KEY (a, b)) PARTITION BY HASH (a) PARTITIONS 4"},
		{"CREATE TABLE c (id SMALLINT PRIMARY KEY) PARTITION BY HASH (id) PARTITIONS 4", ora, mar,
			"CREATE TABLE c (id SMALLINT PRIMARY KEY) PARTITION BY HASH (id) PARTITIONS 4"},
		// Invisible indexes: MariaDB spells them IGNORED.
		{"CREATE INDEX i ON t (c) INVISIBLE", my, mar, "CREATE INDEX i ON t (c) IGNORED"},
		{"CREATE INDEX i ON t (c) INVISIBLE", ora, mar, "CREATE INDEX i ON t (c) IGNORED"},
		{"CREATE INDEX i ON t (c) IGNORED", mar, my, "CREATE INDEX i ON t (c) INVISIBLE"},
		{"CREATE INDEX i ON t (c) IGNORED", mar, ora, "CREATE INDEX i ON t (c) INVISIBLE"},
		{"CREATE INDEX i ON t (c) NOT IGNORED", mar, my, "CREATE INDEX i ON t (c) VISIBLE"},
		// Index fill factor and included columns mean the same in
		// PostgreSQL and SQL Server.
		{"CREATE INDEX i ON t (c) WITH (fillfactor=70)", pg, ms, "CREATE INDEX i ON t (c) WITH (fillfactor = 70)"},
		{"CREATE INDEX i ON t (c) WITH (FILLFACTOR = 80)", ms, pg, "CREATE INDEX i ON t (c) WITH (FILLFACTOR = 80)"},
		{"CREATE INDEX i ON t (c) INCLUDE (b)", pg, ms, "CREATE INDEX i ON t (c) INCLUDE (b)"},
		{"CREATE INDEX i ON t (c) INCLUDE (b)", ms, pg, "CREATE INDEX i ON t (c) INCLUDE (b)"},
		// A generic source's plain ClickHouse engine.
		{"CREATE TABLE c (id INT) ENGINE=Memory", gen, ch, "CREATE TABLE c (id INT) ENGINE=Memory"},
		// The source dialect itself is never refused, and Snowflake has no
		// live engine here (#1044).
		{"CREATE TABLE c (id INT) PCTFREE 10 NOLOGGING", ora, ora, "CREATE TABLE c (id INT) PCTFREE 10 NOLOGGING"},
		{"CREATE TABLE c (id INT) WITH (fillfactor=70)", pg, sf, "CREATE TABLE c (id INT) WITH (fillfactor = 70)"},
		// Session temporary tables in the target's spelling: MySQL, MariaDB
		// and ClickHouse accept only TEMPORARY, SQLite has no LOCAL, and
		// PostgreSQL's GLOBAL is ignored. Oracle keeps a global one.
		{"CREATE TEMP TABLE c (a INT)", pg, my, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE TEMP TABLE c (a INT)", pg, sl, "CREATE TEMP TABLE c (a INT)"},
		{"CREATE TEMP TABLE c (a INT)", sl, ch, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE LOCAL TEMPORARY TABLE c (a INT)", pg, sl, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT)", pg, mar, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE TEMPORARY TABLE c (a INT)", my, pg, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE TEMPORARY TABLE c (a INT)", pg, ch, "CREATE TEMPORARY TABLE c (a INT)"},
		{"CREATE GLOBAL TEMP TABLE c (a INT)", ms, ora, "CREATE GLOBAL TEMPORARY TABLE c (a INT)"},
		{"CREATE TEMP TABLE c (a INT)", pg, sf, "CREATE TEMP TABLE c (a INT)"},
		{"DROP TEMPORARY TABLE c", my, ch, "DROP TEMPORARY TABLE c"},
		{"DROP TEMPORARY TABLE c", my, mar, "DROP TEMPORARY TABLE c"},
	}
	for _, tc := range kept {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

// TestTranspileLeavesUncheckedTargetsDDLOptions pins the targets the option
// tables do not check: BigQuery, Redshift and generic get no target check at
// all (hazardKnown), and Snowflake has no live engine here (#1044). Options,
// table kinds, partitioning and the PostgreSQL clauses pass through as
// written for all four.
func TestTranspileLeavesUncheckedTargetsDDLOptions(t *testing.T) {
	cases := []struct {
		sql  string
		from keywords.SQLDialect
		want string
	}{
		{"CREATE TABLE c (id INT) WITH (fillfactor=70)", pg, "CREATE TABLE c (id INT) WITH (fillfactor = 70)"},
		{"CREATE TABLE c (id INT) PCTFREE 10 NOLOGGING", ora, "CREATE TABLE c (id INT) PCTFREE 10 NOLOGGING"},
		{"CREATE INDEX i ON t (c) TABLESPACE x", pg, "CREATE INDEX i ON t (c) TABLESPACE x"},
		{"CREATE INDEX CONCURRENTLY i ON t (c)", pg, "CREATE INDEX CONCURRENTLY i ON t (c)"},
		{"CREATE TABLE c (id INT) INHERITS (p)", pg, "CREATE TABLE c (id INT) INHERITS (p)"},
		{"CREATE UNLOGGED TABLE c (id INT)", pg, "CREATE UNLOGGED TABLE c (id INT)"},
		{"CREATE TEMP TABLE c (a INT)", pg, "CREATE TEMP TABLE c (a INT)"},
		{"CREATE GLOBAL TEMPORARY TABLE c (a INT)", ora, "CREATE GLOBAL TEMPORARY TABLE c (a INT)"},
		{"CREATE TABLE c (id INT) PARTITION BY RANGE (id)", pg, "CREATE TABLE c (id INT) PARTITION BY RANGE (id)"},
		{"CREATE TABLE c (r VARCHAR2(10)) PARTITION BY HASH (r) PARTITIONS 4", ora,
			"CREATE TABLE c (r VARCHAR2(10)) PARTITION BY HASH (r) PARTITIONS 4"},
	}
	for _, to := range []keywords.SQLDialect{keywords.DialectBigQuery, keywords.DialectRedshift, gen, sf} {
		for _, tc := range cases {
			wantTranspiled(t, tc.sql, tc.from, to, tc.want)
		}
	}
}
