// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// typedCase is one statement that parsed to a verbatim UtilityStatement
// before #1047 and now parses to a typed node. SQL() writes the input back
// (the inputs are written in SQL()'s canonical spacing), Text keeps the
// source, and check looks at the fields.
type typedCase struct {
	dialect keywords.SQLDialect
	sql     string
	check   func(t *testing.T, s ast.Statement)
}

func typedAs[T any](t *testing.T, s ast.Node) T {
	t.Helper()
	v, ok := s.(T)
	if !ok {
		var zero T
		t.Fatalf("got %T, want %T", s, zero)
	}
	return v
}

func wantEqual[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

var (
	snow = keywords.DialectSnowflake
	ora  = keywords.DialectOracle
	pgD  = keywords.DialectPostgreSQL
	myD  = keywords.DialectMySQL
	maD  = keywords.DialectMariaDB
	msD  = keywords.DialectSQLServer
	slD  = keywords.DialectSQLite
)

func typedCases() []typedCase {
	return []typedCase{
		// Snowflake COPY INTO: table and location forms, options as a typed list.
		{snow, "COPY INTO mytable FROM @mystage FILE_FORMAT = (TYPE = CSV SKIP_HEADER = 1) PATTERN = '.*[.]csv' ON_ERROR = CONTINUE", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CopyIntoStatement](t, s)
			wantEqual(t, "Into", c.Into.Name, "mytable")
			wantEqual(t, "FromLocation", c.FromLocation, "@mystage")
			ff := c.Option("FILE_FORMAT")
			if ff == nil || len(ff.Options) != 2 || ff.Options[0].Name != "TYPE" || ff.Options[0].Value != "CSV" {
				t.Fatalf("FILE_FORMAT = %+v", ff)
			}
			wantEqual(t, "PATTERN", c.Option("pattern").Value, "'.*[.]csv'")
			wantEqual(t, "ON_ERROR", c.Option("ON_ERROR").Value, "CONTINUE")
		}},
		{snow, "COPY INTO mytable (a, b) FROM (SELECT $1, $2 FROM @mystage/path/) FILES = ('a.csv', 'b.csv') FILE_FORMAT = (FORMAT_NAME = 'myfmt')", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CopyIntoStatement](t, s)
			wantEqual(t, "Columns", len(c.Columns), 2)
			typedAs[*ast.SelectStatement](t, c.FromQuery)
			files := c.Option("FILES")
			if files == nil || len(files.Values) != 2 || files.Values[1] != "'b.csv'" {
				t.Fatalf("FILES = %+v", files)
			}
		}},
		{snow, "COPY INTO @mystage/out/ FROM mytable FILE_FORMAT = (TYPE = PARQUET) HEADER = TRUE OVERWRITE = TRUE", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CopyIntoStatement](t, s)
			wantEqual(t, "IntoLocation", c.IntoLocation, "@mystage/out/")
			wantEqual(t, "From", c.From.Name, "mytable")
			wantEqual(t, "HEADER", c.Option("HEADER").Value, "TRUE")
		}},
		{snow, "COPY INTO 's3://bucket/path/' FROM (SELECT * FROM t) STORAGE_INTEGRATION = myint PARTITION BY ('date=' || d) FILE_FORMAT = (TYPE = CSV COMPRESSION = NONE)", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CopyIntoStatement](t, s)
			wantEqual(t, "IntoLocation", c.IntoLocation, "'s3://bucket/path/'")
			if p := c.Option("PARTITION BY"); p == nil || p.Expr == nil {
				t.Fatalf("PARTITION BY = %+v", p)
			}
		}},
		{snow, "COPY INTO t FROM @%t PURGE = TRUE", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "FromLocation", typedAs[*ast.CopyIntoStatement](t, s).FromLocation, "@%t")
		}},
		{snow, "COPY INTO t FROM @~/staged MATCH_BY_COLUMN_NAME = CASE_INSENSITIVE", nil},

		// CREATE TRIGGER, per dialect.
		{pgD, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Period", c.Period, ast.TriggerPeriodBefore)
			wantEqual(t, "Events", len(c.Events), 1)
			wantEqual(t, "Event", c.Events[0].Type, ast.TriggerEventInsert)
			wantEqual(t, "Table", c.Table.Name, "t")
			wantEqual(t, "ForEach", c.ForEach, true)
			wantEqual(t, "ForEachObject", c.ForEachObject, ast.TriggerObjectRow)
			if c.Exec == nil || c.Exec.FuncDesc.Name.Name != "f" {
				t.Fatalf("Exec = %+v", c.Exec)
			}
		}},
		{pgD, "CREATE OR REPLACE TRIGGER trg AFTER UPDATE OF a, b OR DELETE ON s.t FOR EACH STATEMENT EXECUTE PROCEDURE f('x', 1)", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "OrReplace", c.OrReplace, true)
			wantEqual(t, "Events", len(c.Events), 2)
			wantEqual(t, "UPDATE OF columns", len(c.Events[0].Columns), 2)
			wantEqual(t, "Table", c.Table.Name, "s.t")
			wantEqual(t, "ForEachObject", c.ForEachObject, ast.TriggerObjectStatement)
		}},
		{pgD, "CREATE CONSTRAINT TRIGGER trg AFTER INSERT ON t DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.a > 1) EXECUTE FUNCTION f()", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Constraint", c.Constraint, true)
			wantEqual(t, "Deferrable", c.Deferrable, "DEFERRABLE INITIALLY DEFERRED")
			if c.When == nil {
				t.Fatal("When is nil")
			}
		}},
		{pgD, "CREATE TRIGGER trg AFTER INSERT ON t REFERENCING NEW TABLE AS newtab FOR EACH STATEMENT EXECUTE FUNCTION f()", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			if len(c.Referencing) != 1 || c.Referencing[0].TransitionRelationName.Name != "newtab" {
				t.Fatalf("Referencing = %+v", c.Referencing)
			}
		}},
		{pgD, "CREATE TRIGGER trg INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION f()", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "Period", typedAs[*ast.CreateTriggerStatement](t, s).Period, ast.TriggerPeriodInsteadOf)
		}},
		{myD, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Body", len(c.Body), 1)
		}},
		{myD, "CREATE DEFINER = `root`@`localhost` TRIGGER IF NOT EXISTS trg AFTER UPDATE ON t FOR EACH ROW FOLLOWS other INSERT INTO log VALUES (NEW.id)", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Definer", c.Definer, "`root`@`localhost`")
			wantEqual(t, "IfNotExists", c.IfNotExists, true)
			wantEqual(t, "Order", c.Order, "FOLLOWS")
			typedAs[*ast.InsertStatement](t, c.Body[0])
		}},
		{myD, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.a = 1; SET NEW.b = 2; END", nil},
		{maD, "CREATE OR REPLACE TRIGGER trg BEFORE DELETE ON t FOR EACH ROW DELETE FROM c WHERE c.pid = OLD.id", func(t *testing.T, s ast.Statement) {
			typedAs[*ast.DeleteStatement](t, typedAs[*ast.CreateTriggerStatement](t, s).Body[0])
		}},
		{msD, "CREATE TRIGGER trg ON dbo.t AFTER INSERT, UPDATE AS BEGIN SET NOCOUNT ON; UPDATE t SET a = 1; END", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "TableFirst", c.TableFirst, true)
			wantEqual(t, "EventsComma", c.EventsComma, true)
			typedAs[*ast.BlockStatement](t, c.Body[0])
		}},
		{msD, "CREATE OR ALTER TRIGGER dbo.trg ON t INSTEAD OF DELETE AS DELETE FROM t WHERE id IN (SELECT id FROM deleted)", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "OrAlter", typedAs[*ast.CreateTriggerStatement](t, s).OrAlter, true)
		}},
		{msD, "CREATE TRIGGER trg ON t WITH ENCRYPTION FOR INSERT NOT FOR REPLICATION AS PRINT 'x'", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "With", strings.Join(c.With, ","), "ENCRYPTION")
			wantEqual(t, "Period", c.Period, ast.TriggerPeriodFor)
			wantEqual(t, "NotForReplication", c.NotForReplication, true)
		}},
		{msD, "CREATE TRIGGER ddl ON DATABASE FOR CREATE_TABLE AS PRINT 'x'", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Scope", c.Scope, "DATABASE")
			wantEqual(t, "Event", c.Events[0].Name, "CREATE_TABLE")
		}},
		{ora, "CREATE OR REPLACE TRIGGER trg BEFORE INSERT OR UPDATE OF a ON t FOR EACH ROW WHEN (NEW.a > 0) BEGIN :NEW.b := 1; END;", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Events", len(c.Events), 2)
			u := typedAs[*ast.UtilityStatement](t, c.Body[0])
			wantEqual(t, "body kind", u.Kind, "BEGIN")
		}},
		{ora, "CREATE TRIGGER trg AFTER DELETE ON t REFERENCING OLD AS o FOR EACH ROW DECLARE x NUMBER; BEGIN x := 1; END;", nil},
		{ora, "CREATE TRIGGER trg AFTER LOGON ON DATABASE BEGIN NULL; END;", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Scope", c.Scope, "DATABASE")
			wantEqual(t, "Event", c.Events[0].Name, "LOGON")
		}},
		{ora, "CREATE TRIGGER trg FOR INSERT ON t COMPOUND TRIGGER BEFORE STATEMENT IS BEGIN NULL; END BEFORE STATEMENT; END trg;", nil},
		{ora, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW CALL p(1)", nil},
		{slD, "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE c SET n = n + 1; END", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "BodyBlock", c.BodyBlock, true)
			typedAs[*ast.UpdateStatement](t, c.Body[0])
		}},
		{slD, "CREATE TEMP TRIGGER IF NOT EXISTS main.trg BEFORE UPDATE OF a ON t FOR EACH ROW WHEN NEW.a > 0 BEGIN INSERT INTO log VALUES (1); DELETE FROM x; END", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTriggerStatement](t, s)
			wantEqual(t, "Temporary", c.Temporary, "TEMP")
			wantEqual(t, "Body", len(c.Body), 2)
		}},
		{slD, "CREATE TRIGGER trg INSTEAD OF DELETE ON v BEGIN SELECT RAISE(ABORT, 'no'); END", nil},

		// Snowflake CREATE TASK.
		{snow, "CREATE TASK tk WAREHOUSE = wh SCHEDULE = '5 MINUTE' AS INSERT INTO t SELECT 1", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTaskStatement](t, s)
			wantEqual(t, "Warehouse", c.Warehouse(), "wh")
			wantEqual(t, "Schedule", c.Schedule(), "'5 MINUTE'")
			typedAs[*ast.InsertStatement](t, c.Body)
		}},
		{snow, "CREATE OR REPLACE TASK IF NOT EXISTS db.s.tk WAREHOUSE = wh SCHEDULE = 'USING CRON 0 9 * * * UTC' ALLOW_OVERLAPPING_EXECUTION = TRUE COMMENT = 'c' AS CALL p()", nil},
		{snow, "CREATE TASK tk2 AFTER tk1, tk0 WHEN SYSTEM$STREAM_HAS_DATA('s') AS MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", func(t *testing.T, s ast.Statement) {
			c := typedAs[*ast.CreateTaskStatement](t, s)
			wantEqual(t, "After", len(c.After), 2)
			typedAs[*ast.FunctionCall](t, c.When)
			typedAs[*ast.MergeStatement](t, c.Body)
		}},
		{snow, "CREATE TASK tk WAREHOUSE = wh AS BEGIN INSERT INTO t VALUES (1); END", nil},

		// Oracle materialized view logs and ALTER ... COMPILE (checked on
		// Oracle 23ai).
		{ora, "CREATE MATERIALIZED VIEW LOG ON t", nil},
		{ora, "CREATE MATERIALIZED VIEW LOG ON s.t WITH PRIMARY KEY, ROWID (a, b) INCLUDING NEW VALUES", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "Table", m.Table.Name, "s.t")
			wantEqual(t, "WithItems", strings.Join(m.WithItems, ","), "PRIMARY KEY,ROWID")
			wantEqual(t, "WithColumns", len(m.WithColumns), 2)
			wantEqual(t, "NewValues", m.NewValues, "INCLUDING")
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t TABLESPACE users PCTFREE 5 WITH SEQUENCE (a) EXCLUDING NEW VALUES PURGE IMMEDIATE ASYNCHRONOUS", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "Attributes", len(m.Attributes), 2)
			if m.Purge == nil || !m.Purge.Immediate || m.Purge.Mode != "ASYNCHRONOUS" {
				t.Fatalf("Purge = %+v", m.Purge)
			}
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t PCTFREE 5 TABLESPACE users WITH PRIMARY KEY EXCLUDING NEW VALUES PURGE START WITH SYSDATE NEXT SYSDATE + 1", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			if m.Purge == nil || m.Purge.StartWith == nil || m.Purge.Next == nil {
				t.Fatalf("Purge = %+v", m.Purge)
			}
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t STORAGE (INITIAL 1M)", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			st := ast.FindOption(m.Attributes, "STORAGE")
			if st == nil || len(st.Options) != 1 || st.Options[0].Name != "INITIAL" || st.Options[0].Value != "1M" {
				t.Fatalf("STORAGE = %+v", st)
			}
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t PCTFREE 5 STORAGE (INITIAL 64K NEXT 64K MINEXTENTS 1 MAXEXTENTS UNLIMITED MAXSIZE UNLIMITED PCTINCREASE 0 FREELISTS 1 FREELIST GROUPS 1 BUFFER_POOL KEEP FLASH_CACHE DEFAULT CELL_FLASH_CACHE DEFAULT) TABLESPACE users WITH PRIMARY KEY", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "Attributes", len(m.Attributes), 3)
			wantEqual(t, "STORAGE params", len(m.Attributes[1].Options), 11)
		}},
		// The column list may be its own WITH item, or follow an item that
		// is not the last.
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH SEQUENCE (a), PRIMARY KEY", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "WithItems", strings.Join(m.WithItems, ","), "SEQUENCE,PRIMARY KEY")
			wantEqual(t, "WithItemsAfterColumns", m.WithItemsAfterColumns, 1)
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH (a), ROWID", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "WithItemsAfterColumns", typedAs[*ast.MaterializedViewLogStatement](t, s).WithItemsAfterColumns, 1)
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t FOR FAST REFRESH", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "ForRefresh", typedAs[*ast.MaterializedViewLogStatement](t, s).ForRefresh, "FAST")
		}},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID PURGE IMMEDIATE FOR SYNCHRONOUS REFRESH USING s.stg", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "ForRefresh", m.ForRefresh, "SYNCHRONOUS")
			wantEqual(t, "StagingLog", m.StagingLog.Name, "s.stg")
		}},
		{ora, "DROP MATERIALIZED VIEW LOG ON t", func(t *testing.T, s ast.Statement) {
			m := typedAs[*ast.MaterializedViewLogStatement](t, s)
			wantEqual(t, "Drop", m.Drop, true)
			wantEqual(t, "kind", ast.StatementKind(m), "DROP MATERIALIZED VIEW LOG")
		}},
		{ora, "DROP MATERIALIZED VIEW LOG ON s.t", nil},
		{ora, "ALTER PACKAGE p COMPILE", func(t *testing.T, s ast.Statement) {
			a := typedAs[*ast.AlterCompileStatement](t, s)
			wantEqual(t, "ObjectType", a.ObjectType, "PACKAGE")
			wantEqual(t, "kind", ast.StatementKind(a), "ALTER PACKAGE")
		}},
		{ora, "ALTER PACKAGE s.p COMPILE BODY", func(t *testing.T, s ast.Statement) {
			wantEqual(t, "Unit", typedAs[*ast.AlterCompileStatement](t, s).Unit, "BODY")
		}},
		{ora, "ALTER PACKAGE p COMPILE DEBUG PACKAGE REUSE SETTINGS", func(t *testing.T, s ast.Statement) {
			a := typedAs[*ast.AlterCompileStatement](t, s)
			wantEqual(t, "Debug", a.Debug, true)
			wantEqual(t, "ReuseSettings", a.ReuseSettings, true)
		}},
		{ora, "ALTER PROCEDURE p COMPILE", nil},
		{ora, "ALTER PROCEDURE p COMPILE DEBUG REUSE SETTINGS", nil},
		{ora, "ALTER FUNCTION f COMPILE PLSQL_OPTIMIZE_LEVEL = 2 REUSE SETTINGS", func(t *testing.T, s ast.Statement) {
			a := typedAs[*ast.AlterCompileStatement](t, s)
			if len(a.Parameters) != 1 || a.Parameters[0].Name != "PLSQL_OPTIMIZE_LEVEL" || a.Parameters[0].Value != "2" {
				t.Fatalf("Parameters = %+v", a.Parameters)
			}
		}},
		{ora, "ALTER TRIGGER trg COMPILE", nil},
		{ora, "ALTER TYPE ty COMPILE SPECIFICATION", nil},
	}
}

func TestParser_TypedFormerlyVerbatimStatements(t *testing.T) {
	for _, tc := range typedCases() {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("statements = %d, want 1", len(tree.Statements))
			}
			s, ok := tree.Statements[0].(interface {
				ast.Statement
				SQL() string
			})
			if !ok {
				t.Fatalf("%T has no SQL()", tree.Statements[0])
			}
			if _, ok := s.(*ast.UtilityStatement); ok {
				t.Fatalf("still a UtilityStatement")
			}
			want := strings.TrimSuffix(tc.sql, ";")
			if got := strings.TrimSuffix(s.SQL(), ";"); got != want {
				t.Errorf("SQL() = %q\n         want %q", got, want)
			}
			// Text keeps the source as the UtilityStatement did.
			if text := typedText(s); strings.TrimSuffix(text, ";") != want {
				t.Errorf("Text = %q", text)
			}
			if tc.check != nil {
				tc.check(t, tree.Statements[0])
			}
			// The node round-trips through the parser.
			again, err := ParseWithDialect(s.SQL(), tc.dialect)
			if err != nil {
				t.Fatalf("re-parse of SQL(): %v", err)
			}
			defer ast.ReleaseAST(again)
			if got := fmt.Sprintf("%T", again.Statements[0]); got != fmt.Sprintf("%T", s) {
				t.Errorf("re-parse type = %s", got)
			}
		})
	}
}

func typedText(s ast.Statement) string {
	switch n := s.(type) {
	case *ast.CopyIntoStatement:
		return n.Text
	case *ast.CreateTriggerStatement:
		return n.Text
	case *ast.CreateTaskStatement:
		return n.Text
	case *ast.MaterializedViewLogStatement:
		return n.Text
	case *ast.AlterCompileStatement:
		return n.Text
	}
	return ""
}

// The typed nodes report the kinds the verbatim statements had, so code
// keyed on ast.StatementKind (LSP symbols, the C binding, stacked-query
// detection) sees no change.
func TestParser_TypedStatementKindsUnchanged(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		kind    string
	}{
		{snow, "COPY INTO t FROM @s", "COPY"},
		{snow, "CREATE TASK tk AS SELECT 1", "CREATE TASK"},
		{pgD, "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", "CREATE TRIGGER"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "ALTER PROCEDURE p COMPILE", "ALTER PROCEDURE"},
		{ora, "ALTER TYPE ty COMPILE", "ALTER TYPE"},
	}
	for _, tc := range tests {
		tree, err := ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		if got := ast.StatementKind(tree.Statements[0]); got != tc.kind {
			t.Errorf("%s: StatementKind = %q, want %q", tc.sql, got, tc.kind)
		}
		ast.ReleaseAST(tree)
	}
}

// Statements outside the typed grammar stay verbatim UtilityStatements with
// their kind: acceptance and statement boundaries are those of the verbatim
// scan, which still runs first.
func TestParser_TypedFallsBackToVerbatim(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		kind    string
	}{
		{keywords.DialectGeneric, "COPY INTO t FROM @s", "COPY"},
		{pgD, "COPY t FROM STDIN", "COPY"},
		{pgD, "CREATE EVENT TRIGGER et ON ddl_command_start EXECUTE FUNCTION f()", "CREATE EVENT TRIGGER"},
		{ora, "ALTER PROCEDURE p EDITIONABLE", "ALTER PROCEDURE"},
		{ora, "ALTER VIEW v COMPILE", "ALTER VIEW"},
		{ora, "ALTER MATERIALIZED VIEW LOG ON t ADD ROWID", "ALTER MATERIALIZED"},
		// Not valid on Oracle 23ai (ORA-12044, ORA-03049, ORA-00922,
		// ORA-03048, ORA-00940, ORA-02143), so not typed; the verbatim scan
		// accepts them as before.
		{ora, "CREATE MATERIALIZED VIEW LOG ON t NEW VALUES", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID NEW VALUES", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH (a), (b)", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID (a), SEQUENCE (b)", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t WITH (a) ROWID", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t STORAGE (INITIAL 1M ENCRYPT)", "CREATE MATERIALIZED VIEW LOG"},
		{ora, "CREATE MATERIALIZED VIEW LOG ON t STORAGE (OPTIMAL NULL)", "CREATE MATERIALIZED VIEW LOG"},
	}
	for _, tc := range tests {
		tree, err := ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		u, ok := tree.Statements[0].(*ast.UtilityStatement)
		if !ok {
			t.Errorf("%s: got %T, want *ast.UtilityStatement", tc.sql, tree.Statements[0])
		} else if u.Kind != tc.kind || u.SQL() != tc.sql {
			t.Errorf("%s: Kind %q SQL %q", tc.sql, u.Kind, u.SQL())
		}
		ast.ReleaseAST(tree)
	}
}

// DROP MATERIALIZED VIEW LOG is new Oracle grammar (#1047, checked on
// Oracle 23ai); it was an error before and stays one elsewhere.
func TestParser_DropMaterializedViewLogDialectGated(t *testing.T) {
	for _, d := range []keywords.SQLDialect{pgD, myD, msD, snow, keywords.DialectGeneric} {
		if tree, err := ParseWithDialect("DROP MATERIALIZED VIEW LOG ON t", d); err == nil {
			t.Errorf("%s: parsed as %T, want an error", d, tree.Statements[0])
		}
	}
	// A materialized view named log is still a DROP MATERIALIZED VIEW.
	tree, err := ParseWithDialect("DROP MATERIALIZED VIEW log", ora)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	typedAs[*ast.DropStatement](t, tree.Statements[0])
}

// Statement boundaries are those of the verbatim scan: a typed statement
// ends where the UtilityStatement ended.
func TestParser_TypedStatementBoundaries(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    string
	}{
		{snow, "COPY INTO t FROM @s; SELECT 1", "[CopyInto Select]"},
		{snow, "CREATE TASK tk AS INSERT INTO t SELECT 1; SELECT 2", "[CreateTask Select]"},
		{ora, "ALTER PACKAGE p COMPILE BODY;\nSELECT 1 FROM dual", "[AlterCompile Select]"},
		{ora, "DROP MATERIALIZED VIEW LOG ON t; DROP TABLE t", "[MaterializedViewLog Drop]"},
		{slD, "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = n + 1; END; SELECT 1", "[CreateTrigger Select]"},
	}
	for _, tc := range tests {
		tree, err := ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		if got := fmt.Sprint(stmtShapes(tree)); got != tc.want {
			t.Errorf("%s: statements = %s, want %s", tc.sql, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}

// The JSON form of a statement names its Go type: the typed nodes appear
// under their own type names (a documented behaviour change).
func TestParser_TypedNodesMarshal(t *testing.T) {
	tree, err := ParseWithDialect("CREATE TASK tk WAREHOUSE = wh AS SELECT 1", snow)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if _, err := json.Marshal(tree.Statements[0]); err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
}
