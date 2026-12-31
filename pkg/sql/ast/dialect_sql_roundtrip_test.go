// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestDialectASTSQLRoundTrip(t *testing.T) {
	const (
		ch = keywords.DialectClickHouse
		ts = keywords.DialectSQLServer
		sf = keywords.DialectSnowflake
		bq = keywords.DialectBigQuery
		rs = keywords.DialectRedshift
	)
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		kind    ast.Statement
		sql     string
		token   string
	}{
		{ch, (*ast.SelectStatement)(nil), "SELECT j.a.:Int64, j.^a FROM events", ""},
		{ch, (*ast.InsertStatement)(nil), "INSERT INTO events FROM INFILE 'events.csv.gz' COMPRESSION 'gzip' FORMAT CSV", ""},
		{ts, (*ast.AlterStatement)(nil), "ALTER TABLE orders DROP CONSTRAINT old_check, CONSTRAINT old_default", ""},
		{rs, (*ast.AlterStatement)(nil), "ALTER TABLE events ADD PARTITION (year = 2026, month = 4) LOCATION 's3://bucket/2026/04/'", ""},
		{rs, (*ast.CreateGroupStatement)(nil), "CREATE GROUP readers WITH USER alice, bob", "CREATE GROUP"},
		{sf, (*ast.FlowStatement)(nil), "SHOW TABLES ->> SELECT * FROM $1", "->>"},
		{sf, (*ast.SelectStatement)(nil), "SELECT TRANSFORM(items, x INT -> x) FROM orders", ""},
		{bq, (*ast.SelectStatement)(nil), "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS (epsilon = 1, privacy_unit_column = uid) COUNT(*) FROM orders", ""},
		{bq, (*ast.SelectStatement)(nil), "SELECT u FROM orders LEFT OUTER JOIN UNNEST(items) u", ""},
		{keywords.DialectMySQL, (*ast.AlterInstanceStatement)(nil), "ALTER INSTANCE ROTATE INNODB MASTER KEY", "ALTER INSTANCE"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			parseDialectStatements(t, tc.dialect, tc.sql, 1, func(first []ast.Statement) {
				rendered := checkDialectStatement(t, first[0], tc.kind, tc.sql, tc.token)
				parseDialectStatements(t, tc.dialect, rendered, 1, func(next []ast.Statement) {
					if !reflect.DeepEqual(first[0], next[0]) {
						t.Errorf("reparsing %q changed its AST", rendered)
					}
				})
			})
		})
	}
}

func TestDialectASTPartitionEngineSQL(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		engine  string
		value   ast.PartitionEngine
	}{
		{keywords.DialectMariaDB, "MyISAM", ast.PartitionEngineMyISAM},
		{keywords.DialectMySQL, "NDB", ast.PartitionEngineNDB},
		{keywords.DialectMySQL, "NDBCLUSTER", ast.PartitionEngineNDBCluster},
		{keywords.DialectMariaDB, "Aria", ast.PartitionEngineAria},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			sql := "CREATE TABLE events (id INT) PARTITION BY RANGE (id) SUBPARTITION BY HASH (id) " +
				"(PARTITION p VALUES LESS THAN (100) (SUBPARTITION s ENGINE = " + tc.engine + "))"
			check := func(stmt ast.Statement) string {
				var engines []ast.PartitionEngine
				ast.Inspect(stmt, func(n ast.Node) bool {
					if part, ok := n.(*ast.PartitionDefinition); ok {
						engines = append(engines, part.Engine)
					}
					return true
				})
				if !slices.Equal(engines, []ast.PartitionEngine{ast.PartitionEngineDefault, tc.value}) {
					t.Errorf("partition engines = %v, want default partition and %s subpartition", engines, tc.engine)
				}
				return checkDialectStatement(t, stmt, (*ast.CreateTableStatement)(nil), sql, "")
			}
			parseDialectStatements(t, tc.dialect, sql, 1, func(first []ast.Statement) {
				parseDialectStatements(t, tc.dialect, check(first[0]), 1, func(next []ast.Statement) {
					check(next[0])
				})
			})
		})
	}
}

func TestDialectASTExpressionTokens(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		kind    ast.Expression
		tokens  []string
	}{
		{keywords.DialectClickHouse, "SELECT j.a.:Int64, j.^a FROM events", (*ast.FieldAccessExpression)(nil), []string{".:", ".^"}},
		{keywords.DialectBigQuery, "SELECT WITH(a AS 1, a + 2)", (*ast.WithExpression)(nil), []string{"WITH"}},
		{keywords.DialectSQLServer, "UPDATE orders SET body.WRITE('patch', 0, 5)", (*ast.WriteExpression)(nil), []string{"WRITE"}},
		{keywords.DialectSnowflake, "CREATE TABLE orders (id INT) WITH ROW ACCESS POLICY rp ON (id)", (*ast.PolicyBinding)(nil), []string{"rp"}},
		{keywords.DialectSnowflake, "SELECT TRANSFORM(items, x INT -> x) FROM orders", (*ast.LambdaParameter)(nil), []string{"x"}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			parseDialectStatements(t, tc.dialect, tc.sql, 1, func(stmts []ast.Statement) {
				var tokens []string
				ast.Inspect(stmts[0], func(n ast.Node) bool {
					if e, ok := n.(ast.Expression); ok && reflect.TypeOf(e) == reflect.TypeOf(tc.kind) {
						tokens = append(tokens, e.TokenLiteral())
					}
					return true
				})
				if !slices.Equal(tokens, tc.tokens) {
					t.Errorf("%T token literals = %v, want %v", tc.kind, tokens, tc.tokens)
				}
			})
		})
	}
}

func TestDialectASTPrivacySettingWalk(t *testing.T) {
	const sql = "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS (epsilon = 1, privacy_unit_column = uid) COUNT(*) FROM orders"
	parseDialectStatements(t, keywords.DialectBigQuery, sql, 1, func(stmts []ast.Statement) {
		sel, ok := stmts[0].(*ast.SelectStatement)
		if !ok || sel.Privacy != ast.DifferentialPrivacy || len(sel.Settings) != 2 {
			t.Fatalf("expected two differential privacy settings, got %#v", stmts[0])
		}
		var names []string
		ast.Inspect(sel, func(n ast.Node) bool {
			for _, setting := range sel.Settings {
				if n == setting.Value {
					names = append(names, setting.Name)
				}
			}
			return true
		})
		if !slices.Equal(names, []string{"epsilon", "privacy_unit_column"}) {
			t.Errorf("privacy setting values visited in order = %v", names)
		}
	})
}

func TestDialectASTSQLServerPrefixWithoutVendorClause(t *testing.T) {
	const sql = "WITH orders AS (SELECT 1 AS id) SELECT id FROM orders"
	parseDialectStatements(t, keywords.DialectSQLServer, sql, 1, func(stmts []ast.Statement) {
		stmt, ok := stmts[0].(*ast.SelectStatement)
		if !ok || stmt.With == nil {
			t.Fatalf("expected SELECT with a CTE, got %#v", stmts[0])
		}
		if got := stmt.With.SQLServerPrefix(nil); got != "" {
			t.Errorf("ordinary CTE rendered SQL Server prefix %q", got)
		}
		rendered := checkDialectStatement(t, stmt, (*ast.SelectStatement)(nil), sql, "")
		parseDialectStatements(t, keywords.DialectSQLServer, rendered, 1, func(next []ast.Statement) {
			if !reflect.DeepEqual(stmt, next[0]) {
				t.Errorf("reparsing %q changed its AST", rendered)
			}
		})
	})
}

func TestDialectASTRejectsInvalidDiagnosticItem(t *testing.T) {
	const sql = "SIGNAL SQLSTATE '45000' SET UNKNOWN_ITEM = 'x'"
	tree, err := parser.ParseWithDialect(sql, keywords.DialectMySQL)
	if err == nil {
		defer ast.ReleaseAST(tree)
		t.Fatal("SIGNAL accepted an unknown condition information item")
	}
	if !strings.Contains(err.Error(), "diagnostic item") {
		t.Fatalf("wrong error for %q: %v", sql, err)
	}
}

func TestDialectASTSnowflakeFlowReferences(t *testing.T) {
	for _, name := range []string{"$1", "$12"} {
		if !ast.ValidFlowResult(name) {
			t.Errorf("positive flow step %q was refused", name)
		}
	}
	for _, name := range []string{"$", "$0", "$01", "$1x", "step1"} {
		if ast.ValidFlowResult(name) {
			t.Errorf("invalid flow step %q was accepted", name)
		}
	}
}

func TestDialectASTRetargetVendorExpressions(t *testing.T) {
	const variadic = "SELECT f(1, VARIADIC items) FROM orders"
	parseDialectStatements(t, keywords.DialectPostgreSQL, variadic, 1, func(stmts []ast.Statement) {
		rendered := checkDialectStatement(t, stmts[0], (*ast.SelectStatement)(nil), variadic, "")
		parseDialectStatements(t, keywords.DialectPostgreSQL, rendered, 1, func(next []ast.Statement) {
			if !reflect.DeepEqual(stmts[0], next[0]) {
				t.Errorf("reparsing %q changed its AST", rendered)
			}
		})
		const want = "the VARIADIC argument has no equivalent in mysql"
		if err := ast.RetargetOperators(stmts[0], "postgresql", "mysql"); err == nil || err.Error() != want {
			t.Fatalf("retarget %q: %v, want %q", variadic, err, want)
		}
	})

	const object = "SELECT JSON {'id': orders.id} FROM orders"
	parseDialectStatements(t, keywords.DialectOracle, object, 1, func(stmts []ast.Statement) {
		// Formatter callers can choose Oracle even when they don't supply the
		// source dialect. The parsed JSON object must survive that pass.
		if err := ast.RetargetOperators(stmts[0], "", "oracle"); err != nil {
			t.Fatal(err)
		}
		rendered := checkDialectStatement(t, stmts[0], (*ast.SelectStatement)(nil), object, "")
		parseDialectStatements(t, keywords.DialectOracle, rendered, 1, func(next []ast.Statement) {
			if !reflect.DeepEqual(stmts[0], next[0]) {
				t.Errorf("reparsing %q changed its AST", rendered)
			}
		})
	})
}

func TestDialectASTUndropSchemaHasNoChildren(t *testing.T) {
	const sql = "UNDROP SCHEMA IF NOT EXISTS recovered"
	parseDialectStatements(t, keywords.DialectBigQuery, sql, 1, func(stmts []ast.Statement) {
		stmt, ok := stmts[0].(*ast.UndropSchemaStatement)
		if !ok {
			t.Fatalf("expected UNDROP SCHEMA, got %T", stmts[0])
		}
		if children := stmt.Children(); len(children) != 0 {
			t.Errorf("UNDROP SCHEMA has unexpected children: %v", children)
		}
	})
}
