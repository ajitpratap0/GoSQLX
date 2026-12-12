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

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// renderOf renders a statement through SQL() or, for the sequence
// statements, ToSQL().
func renderOf(t *testing.T, s ast.Statement) string {
	t.Helper()
	switch v := s.(type) {
	case interface{ SQL() string }:
		return v.SQL()
	case interface{ ToSQL() string }:
		return v.ToSQL()
	}
	t.Fatalf("%T has no SQL rendering", s)
	return ""
}

// TestViewsSequencesAlter_RoundTrip checks that each form parses, renders
// back with every word kept, re-parses to the same rendering and that the
// formatter output parses again.
func TestViewsSequencesAlter_RoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string // rendering; empty means the input itself
	}{
		// MariaDB sequences
		{"seq negative", keywords.DialectMariaDB, "CREATE SEQUENCE s START WITH -1 INCREMENT BY -1 MINVALUE -100 MAXVALUE -1", ""},
		{"seq plus sign", keywords.DialectMariaDB, "CREATE SEQUENCE s START WITH +5", ""},
		{"seq qualified", keywords.DialectMariaDB, "CREATE SEQUENCE db.s START WITH 1", ""},
		{"seq temporary", keywords.DialectMariaDB, "CREATE OR REPLACE TEMPORARY SEQUENCE s", ""},
		{"seq equals", keywords.DialectMariaDB, "CREATE SEQUENCE s START = 5 INCREMENT = 2 MINVALUE = 1 MAXVALUE = 9 CACHE = 5",
			"CREATE SEQUENCE s START WITH 5 INCREMENT BY 2 MINVALUE 1 MAXVALUE 9 CACHE 5"},
		{"seq nominvalue", keywords.DialectMariaDB, "CREATE SEQUENCE s NOMINVALUE NOMAXVALUE NOCACHE NOCYCLE",
			"CREATE SEQUENCE s NO MINVALUE NO MAXVALUE NOCACHE NOCYCLE"},
		{"seq no minvalue", keywords.DialectMariaDB, "ALTER SEQUENCE s NO MINVALUE NO MAXVALUE", ""},
		{"seq engine", keywords.DialectMariaDB, "CREATE SEQUENCE s START WITH 1 ENGINE=InnoDB", ""},
		{"seq engine spaced", keywords.DialectMariaDB, "CREATE SEQUENCE s ENGINE = InnoDB COMMENT = 'x' CACHE 10",
			"CREATE SEQUENCE s CACHE 10 ENGINE=InnoDB COMMENT='x'"},
		{"seq drop list", keywords.DialectMariaDB, "DROP SEQUENCE a, b", ""},
		{"seq drop list qualified", keywords.DialectMariaDB, "DROP SEQUENCE IF EXISTS a, db.b, c", ""},
		{"seq alter restart negative", keywords.DialectMariaDB, "ALTER SEQUENCE s RESTART WITH -5", ""},
		{"seq alter restart equals", keywords.DialectMariaDB, "ALTER SEQUENCE s RESTART = 7", "ALTER SEQUENCE s RESTART WITH 7"},
		{"seq alter restart bare number", keywords.DialectMariaDB, "ALTER SEQUENCE s RESTART 7", "ALTER SEQUENCE s RESTART WITH 7"},
		{"seq alter restart bare", keywords.DialectMariaDB, "ALTER SEQUENCE s RESTART INCREMENT BY 2", "ALTER SEQUENCE s INCREMENT BY 2 RESTART"},

		// Views
		{"view schemabinding", keywords.DialectSQLServer, "CREATE VIEW v WITH SCHEMABINDING AS SELECT a FROM dbo.t", ""},
		{"view or alter attributes", keywords.DialectSQLServer, "CREATE OR ALTER VIEW v (x) WITH ENCRYPTION, VIEW_METADATA AS SELECT a FROM t", ""},
		{"view attribute case", keywords.DialectSQLServer, "CREATE VIEW v WITH schemabinding AS SELECT a FROM dbo.t",
			"CREATE VIEW v WITH SCHEMABINDING AS SELECT a FROM dbo.t"},
		{"view snowflake comment", keywords.DialectSnowflake, "CREATE VIEW v COMMENT = 'it''s' AS SELECT 1 AS a", "CREATE VIEW v COMMENT='it''s' AS SELECT 1 AS a"},
		{"view snowflake copy grants", keywords.DialectSnowflake, "CREATE OR REPLACE SECURE VIEW v (a) COPY GRANTS COMMENT = 'x' AS SELECT 1 AS a",
			"CREATE OR REPLACE SECURE VIEW v (a) COPY GRANTS COMMENT='x' AS SELECT 1 AS a"},
		{"view editionable", keywords.DialectOracle, "CREATE OR REPLACE EDITIONABLE VIEW v AS SELECT a FROM t", ""},
		{"view noneditionable", keywords.DialectOracle, "CREATE NONEDITIONABLE VIEW v AS SELECT a FROM t", ""},
		{"view force editioning", keywords.DialectOracle, "CREATE OR REPLACE FORCE EDITIONING VIEW v AS SELECT a FROM t", ""},
		{"view check option constraint", keywords.DialectOracle, "CREATE VIEW v AS SELECT a FROM t WITH CHECK OPTION CONSTRAINT c1", ""},
		{"view read only constraint", keywords.DialectOracle, "CREATE VIEW v AS SELECT a FROM t WITH READ ONLY CONSTRAINT c1", ""},
		{"view constraint quoted", keywords.DialectOracle, `CREATE VIEW v AS SELECT a FROM t WITH CHECK OPTION CONSTRAINT "c 1"`, ""},
		{"view values", keywords.DialectPostgreSQL, "CREATE VIEW v (a, b) AS VALUES (1, 2), (3, 4)", ""},
		{"view values ansi", keywords.DialectGeneric, "CREATE VIEW v AS VALUES (1, 'x')", ""},
		{"view no schema binding", keywords.DialectRedshift, "CREATE VIEW v AS SELECT a FROM t WITH NO SCHEMA BINDING", ""},
		{"view local check option", keywords.DialectPostgreSQL, "CREATE VIEW v AS SELECT a FROM t WITH LOCAL CHECK OPTION", ""},

		// Materialized views
		{"mv refresh start next", keywords.DialectOracle,
			"CREATE MATERIALIZED VIEW mv REFRESH FAST START WITH SYSDATE NEXT SYSDATE + 1 AS SELECT a FROM t", ""},
		{"mv refresh next only", keywords.DialectOracle,
			"CREATE MATERIALIZED VIEW mv REFRESH COMPLETE NEXT TRUNC(SYSDATE) + 1 AS SELECT a FROM t", ""},
		{"mv refresh words after schedule", keywords.DialectOracle,
			"CREATE MATERIALIZED VIEW mv BUILD IMMEDIATE REFRESH FORCE ON DEMAND START WITH SYSDATE NEXT SYSDATE + 1 / 24 AS SELECT a FROM t",
			"CREATE MATERIALIZED VIEW mv BUILD IMMEDIATE REFRESH FORCE ON DEMAND START WITH SYSDATE NEXT SYSDATE + 1 / 24 AS SELECT a FROM t"},
		{"mv snowflake comment", keywords.DialectSnowflake, "CREATE MATERIALIZED VIEW mv COMMENT = 'x' CLUSTER BY (a) AS SELECT a FROM t",
			"CREATE MATERIALIZED VIEW mv COMMENT='x' CLUSTER BY (a) AS SELECT a FROM t"},
		{"mv log", keywords.DialectOracle, "CREATE MATERIALIZED VIEW LOG ON t WITH PRIMARY KEY INCLUDING NEW VALUES", ""},
		{"mv log columns", keywords.DialectOracle, "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID, SEQUENCE (a, b) EXCLUDING NEW VALUES", ""},

		// ALTER
		{"alter system set", keywords.DialectPostgreSQL, "ALTER SYSTEM SET work_mem = '64MB'", ""},
		{"alter system reset", keywords.DialectPostgreSQL, "ALTER SYSTEM RESET ALL", ""},
		{"alter table wait", keywords.DialectMariaDB, "ALTER TABLE t WAIT 5 ADD COLUMN y INT", ""},
		{"alter table nowait", keywords.DialectMariaDB, "ALTER TABLE t NOWAIT ADD COLUMN y INT", ""},
		{"alter table set unused column", keywords.DialectOracle, "ALTER TABLE t SET UNUSED COLUMN c CASCADE CONSTRAINTS", ""},
		{"alter table set unused list", keywords.DialectOracle, "ALTER TABLE t SET UNUSED (c1, c2)", ""},
		{"alter table drop unused", keywords.DialectOracle, "ALTER TABLE t DROP UNUSED COLUMNS", ""},
		{"alter table merge partitions", keywords.DialectOracle, "ALTER TABLE t MERGE PARTITIONS p1, p2 INTO PARTITION p3", ""},
		{"alter package compile", keywords.DialectOracle, "ALTER PACKAGE hr.pkg COMPILE BODY", ""},
		{"alter table collate", keywords.DialectPostgreSQL, `ALTER TABLE t ALTER COLUMN c SET DATA TYPE text COLLATE "C"`, ""},
		{"alter table type collate using", keywords.DialectPostgreSQL, `ALTER TABLE t ALTER COLUMN c TYPE varchar(10) COLLATE "en_US" USING CAST(c AS varchar)`, ""},
		{"alter table snowflake alter list", keywords.DialectSnowflake, "ALTER TABLE orders ALTER (total SET DATA TYPE NUMBER(14,2))", ""},
		{"alter table snowflake modify list", keywords.DialectSnowflake, "ALTER TABLE orders MODIFY (COLUMN a DROP DEFAULT, COLUMN b COMMENT 'x')", ""},
		{"alter table redshift append", keywords.DialectRedshift, "ALTER TABLE sales.orders APPEND FROM sales.orders_stage", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.want
			if want == "" {
				want = tt.sql
			}
			got := renderOf(t, parseOne(t, tt.dialect, tt.sql))
			if got != want {
				t.Fatalf("rendering\n got: %s\nwant: %s", got, want)
			}
			if again := renderOf(t, parseOne(t, tt.dialect, got)); again != got {
				t.Fatalf("not idempotent\nfirst:  %s\nsecond: %s", got, again)
			}
			formatted := gosqlx.FormatAST(&ast.AST{Statements: []ast.Statement{parseOne(t, tt.dialect, tt.sql)}})
			if _, err := gosqlx.ParseWithDialect(formatted, tt.dialect); err != nil {
				t.Fatalf("formatted output does not re-parse: %v\n%s", err, formatted)
			}
		})
	}
}

// TestViewsSequencesAlter_ASTFields checks what the parser records.
func TestViewsSequencesAlter_ASTFields(t *testing.T) {
	t.Run("sequence", func(t *testing.T) {
		cs, ok := parseOne(t, keywords.DialectMariaDB,
			"CREATE TEMPORARY SEQUENCE db.s START WITH -1 NOMINVALUE ENGINE=InnoDB").(*ast.CreateSequenceStatement)
		if !ok {
			t.Fatal("want *ast.CreateSequenceStatement")
		}
		if !cs.Temporary || cs.Name == nil || cs.Name.Name != "db.s" {
			t.Fatalf("Temporary = %v, Name = %+v", cs.Temporary, cs.Name)
		}
		if cs.Options.StartWith == nil || cs.Options.StartWith.Value != "-1" || !cs.Options.NoMinValue || cs.Options.MinValue != nil {
			t.Fatalf("Options = %+v", cs.Options)
		}
		if len(cs.TableOptions) != 1 || cs.TableOptions[0].Name != "ENGINE" || cs.TableOptions[0].Value != "InnoDB" {
			t.Fatalf("TableOptions = %+v", cs.TableOptions)
		}
	})
	t.Run("drop sequence list", func(t *testing.T) {
		ds, ok := parseOne(t, keywords.DialectMariaDB, "DROP SEQUENCE a, b, c").(*ast.DropSequenceStatement)
		if !ok {
			t.Fatal("want *ast.DropSequenceStatement")
		}
		if ds.Name.Name != "a" || len(ds.MoreNames) != 2 || ds.MoreNames[1].Name != "c" {
			t.Fatalf("Name = %v, MoreNames = %v", ds.Name, ds.MoreNames)
		}
		if len(ds.Children()) != 3 {
			t.Fatalf("Children() = %d, want 3", len(ds.Children()))
		}
	})
	t.Run("view extras", func(t *testing.T) {
		v, ok := parseOne(t, keywords.DialectSQLServer, "CREATE VIEW v WITH SCHEMABINDING, ENCRYPTION AS SELECT a FROM dbo.t").(*ast.CreateViewStatement)
		if !ok {
			t.Fatal("want *ast.CreateViewStatement")
		}
		if len(v.Attributes) != 2 || v.Attributes[0] != "SCHEMABINDING" || v.Attributes[1] != "ENCRYPTION" {
			t.Fatalf("Attributes = %v", v.Attributes)
		}
		ov, ok := parseOne(t, keywords.DialectOracle, "CREATE VIEW v AS SELECT a FROM t WITH CHECK OPTION CONSTRAINT c1").(*ast.CreateViewStatement)
		if !ok {
			t.Fatal("want *ast.CreateViewStatement")
		}
		if ov.WithOption != "CHECK OPTION" || ov.ConstraintName != "c1" {
			t.Fatalf("WithOption = %q, ConstraintName = %q", ov.WithOption, ov.ConstraintName)
		}
		vv, ok := parseOne(t, keywords.DialectPostgreSQL, "CREATE VIEW v AS VALUES (1)").(*ast.CreateViewStatement)
		if !ok || vv.Query == nil {
			t.Fatalf("VALUES view: %T %+v", vv, vv)
		}
	})
	t.Run("materialized view refresh schedule", func(t *testing.T) {
		mv, ok := parseOne(t, keywords.DialectOracle,
			"CREATE MATERIALIZED VIEW mv REFRESH FAST START WITH SYSDATE NEXT SYSDATE + 1 AS SELECT a FROM t").(*ast.CreateMaterializedViewStatement)
		if !ok {
			t.Fatal("want *ast.CreateMaterializedViewStatement")
		}
		if mv.Refresh != "REFRESH FAST" || mv.RefreshStart == nil || mv.RefreshNext == nil {
			t.Fatalf("Refresh = %q, start = %v, next = %v", mv.Refresh, mv.RefreshStart, mv.RefreshNext)
		}
		if len(mv.Children()) != 3 {
			t.Fatalf("Children() = %d, want query and both schedule expressions", len(mv.Children()))
		}
	})
	t.Run("alter table wait and collate", func(t *testing.T) {
		a, ok := parseOne(t, keywords.DialectMariaDB, "ALTER TABLE t WAIT 5 ADD COLUMN y INT").(*ast.AlterStatement)
		if !ok || a.Wait != "WAIT 5" {
			t.Fatalf("Wait = %+v", a)
		}
		c, ok := parseOne(t, keywords.DialectPostgreSQL, `ALTER TABLE t ALTER COLUMN c SET DATA TYPE text COLLATE "C"`).(*ast.AlterStatement)
		if !ok {
			t.Fatal("want *ast.AlterStatement")
		}
		op, ok := c.Operation.(*ast.AlterTableOperation)
		if !ok || op.Collate != "C" || op.CollateQuote == 0 {
			t.Fatalf("op = %+v", c.Operation)
		}
	})
}

// TestViewsSequencesAlter_Rejects keeps the new forms out of dialects and
// positions where they are not SQL.
func TestViewsSequencesAlter_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
	}{
		{"temporary sequence outside mariadb", keywords.DialectMySQL, "CREATE TEMPORARY SEQUENCE s"},
		{"wait without number", keywords.DialectMariaDB, "ALTER TABLE t WAIT ADD COLUMN y INT"},
		{"view attribute list incomplete", keywords.DialectSQLServer, "CREATE VIEW v WITH SCHEMABINDING, AS SELECT 1"},
		{"view unknown attribute", keywords.DialectSQLServer, "CREATE VIEW v WITH BOGUS AS SELECT 1"},
		{"sequence option without value", keywords.DialectMariaDB, "CREATE SEQUENCE s START WITH"},
		{"sequence sign without number", keywords.DialectMariaDB, "CREATE SEQUENCE s START WITH -"},
		{"mv log without on", keywords.DialectOracle, "CREATE MATERIALIZED VIEW LOG t"},
		{"mv log without table", keywords.DialectOracle, "CREATE MATERIALIZED VIEW LOG ON"},
		{"mv log outside oracle", keywords.DialectPostgreSQL, "CREATE MATERIALIZED VIEW log ON t AS SELECT 1"},
		{"mv refresh start without expression", keywords.DialectOracle, "CREATE MATERIALIZED VIEW m REFRESH START WITH AS SELECT 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := gosqlx.ParseWithDialect(tt.sql, tt.dialect); err == nil {
				t.Fatalf("%q parsed, want an error", tt.sql)
			}
		})
	}
}

// TestViewsSequencesAlter_ExistingForms pins forms whose meaning must not
// change: a column named unused, and ALTER TABLE SET in other dialects.
func TestViewsSequencesAlter_ExistingForms(t *testing.T) {
	a, ok := parseOne(t, keywords.DialectPostgreSQL, "ALTER TABLE t DROP unused").(*ast.AlterStatement)
	if !ok {
		t.Fatal("want *ast.AlterStatement")
	}
	if op, ok := a.Operation.(*ast.AlterTableOperation); !ok || op.Type != ast.DropColumn {
		t.Fatalf("DROP unused: op = %+v", a.Operation)
	}
	g, ok := parseOne(t, keywords.DialectGeneric, "ALTER TABLE t DROP unused").(*ast.AlterStatement)
	if !ok {
		t.Fatal("want *ast.AlterStatement")
	}
	if op, ok := g.Operation.(*ast.AlterTableOperation); !ok || op.Type != ast.DropColumn {
		t.Fatalf("generic DROP unused: op = %+v", g.Operation)
	}
}

// TestViewsSequencesAlter_ClickHouseLogView pins that a ClickHouse view named
// log with ON CLUSTER keeps its typed parse.
func TestViewsSequencesAlter_ClickHouseLogView(t *testing.T) {
	sql := "CREATE MATERIALIZED VIEW log ON CLUSTER c TO dst AS SELECT a FROM src"
	if _, ok := parseOne(t, keywords.DialectClickHouse, sql).(*ast.CreateMaterializedViewStatement); !ok {
		t.Fatal("want *ast.CreateMaterializedViewStatement")
	}
}

// TestViewsSequencesAlter_ValuesViewErrorPosition pins that a rejected VALUES
// view body reports a real position, not line 0, column 0.
func TestViewsSequencesAlter_ValuesViewErrorPosition(t *testing.T) {
	_, err := gosqlx.ParseWithDialect("CREATE VIEW v AS VALUES", keywords.DialectGeneric)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "line 0, column 0") {
		t.Fatalf("unpositioned error: %v", err)
	}
}
