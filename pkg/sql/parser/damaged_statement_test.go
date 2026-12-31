// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func parseDamaged(sql, dialect string) error {
	tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
	if err != nil {
		return err
	}
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return err
	}
	tree, err := NewParser(WithDialect(dialect)).ParseFromModelTokens(tokens)
	if err == nil {
		ast.ReleaseAST(tree)
	}
	return err
}

// TestIncompleteClausesAreRefused holds forms that no dialect accepts, with the
// position and the text of the error. The first twelve were accepted with the
// last clause dropped, or refused without a position.
func TestIncompleteClausesAreRefused(t *testing.T) {
	const actions = "expected CASCADE, RESTRICT, SET NULL, SET DEFAULT or NO ACTION, got "
	for _, tc := range []struct {
		dialect, sql string
		column       int
		message      string
	}{
		{"postgresql", "CREATE VIEW v AS SELECT 1 WITH", 31, "expected CHECK OPTION after WITH, got EOF"},
		{"postgresql", "CREATE VIEW v AS SELECT 1 WITH CHECK", 37, "expected OPTION after CHECK, got EOF"},
		{"mysql", "CREATE VIEW v AS SELECT 1 WITH LOCAL", 37, "expected CHECK OPTION after WITH, got EOF"},
		{"mysql", "CREATE VIEW v AS SELECT 1 WITH CASCADED CHECK x", 47, "expected OPTION after CHECK, got IDENTIFIER"},
		{"postgresql", "CREATE MATERIALIZED VIEW v AS SELECT 1 WITH", 44, "expected DATA or NO DATA after WITH, got EOF"},
		{"postgresql", "REFRESH MATERIALIZED VIEW v WITH", 33, "expected DATA or NO DATA after WITH, got EOF"},
		{"postgresql", "CREATE TABLE t (a INT REFERENCES u(a) ON DELETE DEFAULT)", 49, actions + "DEFAULT"},
		{"postgresql", "CREATE TABLE t (a INT REFERENCES u(a) ON UPDATE)", 48, actions + "RPAREN"},
		{"sqlserver", "INSERT INTO t WITH ( ) (a) VALUES (1)", 22, "expected table hint inside WITH (...), got RPAREN"},
		{"sqlserver", "SELECT a FROM t WITH ()", 23, "expected table hint inside WITH (...), got RPAREN"},
		{"mysql", "CALL p(1", 9, "expected ), got EOF"},
		{"snowflake", "SELECT * FROM t MATCH_RECOGNIZE (PATTERN (a", 44, "expected ) to close PATTERN, got EOF"},
		{"mysql", "SIGNAL SQLSTATE '45-00'", 17, "expected SQLSTATE, got STRING"},
		{"mysql", "GET DIAGNOSTICS a = NUMBER", 17, "expected user variable, got IDENTIFIER"},
		{"mysql", "CREATE TABLE t (a INT) PARTITION BY LIST (a) (PARTITION p0 VALUES IN (5) ENGINE = Aria)", 83, "expected partition storage engine, got IDENTIFIER"},
		{"oracle", "ALTER TABLE t DROP (a, 1)", 24, "expected column name, got NUMBER"},
		{"postgresql", "UPDATE t SET c[1].* = 1", 21, "expected assignable field, got EQ"},
		{"postgresql", "SELECT INTERVAL(9) '1 s'", 17, "expected interval precision from 0 to 6, got NUMBER"},
		{"postgresql", "SELECT INTERVAL(3 '1 s'", 19, "expected ), got STRING"},
		{"redshift", "CREATE RLS POLICY p WITH () USING (a = 1)", 29, "expected policy input parameters, got USING"},
		{"snowflake", "SELECT * FROM SEMANTIC_VIEW(v WHERE a = 1)", 31, "expected semantic view clause before WHERE, got WHERE"},
		{"snowflake", "SELECT * FROM SEMANTIC_VIEW(v() DIMENSIONS a)", 33, "expected semantic view name, got IDENTIFIER"},
		{"sqlserver", "UPDATE t SET (a).WRITE('x', 0, 1)", 17, "expected column before .WRITE, got PERIOD"},
		{"sqlserver", "MERGE TOP (5) WITH TIES INTO t USING s ON t.a = s.a WHEN MATCHED THEN DELETE", 25, "expected MERGE TOP (count) [PERCENT], got INTO"},
		{"bigquery", "SELECT WITH(1 AS 2, 3)", 13, "expected binding name, got NUMBER"},
	} {
		err := parseDamaged(tc.sql, tc.dialect)
		var refused *goerrors.Error
		if !errors.As(err, &refused) {
			t.Errorf("%s: %q was accepted (%v)", tc.dialect, tc.sql, err)
			continue
		}
		if refused.Message != tc.message || refused.Location.Line != 1 || refused.Location.Column != tc.column {
			t.Errorf("%s: %q\ngot  %s at %+v\nwant %s at column %d", tc.dialect, tc.sql, refused.Message, refused.Location, tc.message, tc.column)
		}
	}
}

// TestDamagedStatementsAreLocated cuts each statement of the vendor guides
// after every token and leaves out every single token. The parser must accept
// the rest or name a position inside it.
func TestDamagedStatementsAreLocated(t *testing.T) {
	files, err := filepath.Glob("../../formatter/testdata/vendor_guides/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no guide files (%v)", err)
	}
	for _, file := range files {
		dialect := strings.TrimSuffix(filepath.Base(file), ".sql")
		t.Run(dialect, func(t *testing.T) {
			t.Parallel()
			text, err := os.ReadFile(file) // #nosec G304 -- a testdata path from the glob above
			if err != nil {
				t.Fatal(err)
			}
			tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
			if err != nil {
				t.Fatal(err)
			}
			for sql := range strings.Lines(string(text)) {
				sql = strings.TrimSpace(sql)
				if sql == "" || strings.HasPrefix(sql, "-- ") {
					continue
				}
				tokens, err := tkz.Tokenize([]byte(sql))
				if err != nil {
					t.Fatalf("%s\n%v", sql, err)
				}
				for i := range tokens {
					start, end := tokens[i].Start.Column-1, tokens[i].End.Column-1
					if start < 1 || end > len(sql) || start >= end {
						continue
					}
					checkDamaged(t, sql[:start], dialect)
					checkDamaged(t, sql[:start]+sql[end:], dialect)
				}
			}
		})
	}
}

func checkDamaged(t *testing.T, sql, dialect string) {
	t.Helper()
	err := parseDamaged(sql, dialect)
	if err == nil {
		return
	}
	var refused *goerrors.Error
	if !errors.As(err, &refused) {
		t.Errorf("%s\nno structured error: %v", sql, err)
		return
	}
	if refused.Location.Line != 1 || refused.Location.Column < 1 || refused.Location.Column > len(sql)+1 {
		t.Errorf("%s\n%s at %+v", sql, refused.Message, refused.Location)
	}
}
