// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The typed forms of formerly verbatim statements (#1047) are formatted like
// other typed statements: keyword case applies to their own keywords and a
// nested query is formatted, while a verbatim leaf (a PL/SQL body) is kept
// as written. Option names are keywords and are cased; values are kept.
// Before #1047 the whole statement was kept as written.
func TestFormat_TypedFormerlyVerbatimStatements(t *testing.T) {
	lower := ast.CompactStyle()
	lower.KeywordCase = ast.KeywordLower
	tests := []struct {
		dialect keywords.SQLDialect
		in      string
		want    string
	}{
		{keywords.DialectSnowflake, "COPY INTO t FROM (SELECT $1 FROM @s) FILE_FORMAT = (TYPE = CSV)",
			"copy into t from (select $1 from @s) file_format = (type = CSV)"},
		{keywords.DialectSnowflake, "CREATE TASK tk WAREHOUSE = wh AFTER a AS SELECT 1",
			"create task tk warehouse = wh after a as select 1"},
		{keywords.DialectPostgreSQL, "CREATE TRIGGER trg BEFORE UPDATE ON t FOR EACH ROW WHEN (OLD.a IS DISTINCT FROM NEW.a) EXECUTE FUNCTION f()",
			"create trigger trg before update on t for each row when (OLD.a is distinct from NEW.a) execute function f()"},
		{keywords.DialectSQLite, "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = n + 1; END",
			"create trigger trg after insert on t begin update u set n = n + 1; end"},
		{keywords.DialectOracle, "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := 1; END;",
			"create or replace trigger trg before insert on t for each row BEGIN :NEW.id := 1; END;"},
		{keywords.DialectOracle, "ALTER PACKAGE p COMPILE BODY REUSE SETTINGS",
			"alter package p compile body reuse settings"},
		{keywords.DialectOracle, "DROP MATERIALIZED VIEW LOG ON t",
			"drop materialized view log on t"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			style := lower
			style.Dialect = string(tc.dialect)
			if got := formatWithDialect(t, tc.in, tc.dialect, style); got != tc.want {
				t.Fatalf("format = %q\n          want %q", got, tc.want)
			}
		})
	}
}

// In the readable layout every trigger body statement starts on its own line
// (and END of a block body too), whatever the statement's own clause count;
// the compact layout keeps the trigger on one line.
func TestFormat_TriggerBodyLayout(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		in      string
		want    string
	}{
		{keywords.DialectSQLite, "CREATE TRIGGER IF NOT EXISTS tr AFTER INSERT ON t BEGIN UPDATE x SET a=1; DELETE FROM y; END",
			"CREATE TRIGGER IF NOT EXISTS tr AFTER INSERT ON t BEGIN\nUPDATE x\nSET a = 1;\nDELETE FROM y;\nEND"},
		{keywords.DialectMySQL, "CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW DELETE FROM y",
			"CREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW\nDELETE FROM y"},
		{keywords.DialectSQLServer, "CREATE TRIGGER tr ON t AFTER INSERT AS DELETE FROM y",
			"CREATE TRIGGER tr ON t AFTER INSERT AS\nDELETE FROM y"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			style := ast.ReadableStyle()
			style.Dialect = string(tc.dialect)
			got := formatWithDialect(t, tc.in, tc.dialect, style)
			if got != tc.want && got != tc.want+";" {
				t.Fatalf("format = %q\n          want %q", got, tc.want)
			}
			if again := formatWithDialect(t, got, tc.dialect, style); again != got {
				t.Fatalf("format is not idempotent:\n%q\n%q", got, again)
			}
			compact := ast.CompactStyle()
			compact.Dialect = string(tc.dialect)
			if c := formatWithDialect(t, tc.in, tc.dialect, compact); strings.Contains(c, "\n") {
				t.Fatalf("compact format = %q, want one line", c)
			}
		})
	}
}
