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
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestClickHouseStatementSettings(t *testing.T) {
	cases := []struct {
		sql      string
		name     string
		settings func(ast.Statement) []ast.QuerySetting
	}{
		{"INSERT INTO t SELECT 1 SETTINGS max_threads = 1", "max_threads", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.InsertStatement).Query.(*ast.SelectStatement).Settings
		}},
		{"DROP TABLE t SYNC SETTINGS max_threads = 1", "max_threads", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.DropStatement).Settings
		}},
		{"ALTER TABLE t DELETE WHERE a = 1 SETTINGS mutations_sync = 2", "mutations_sync", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.AlterStatement).Settings
		}},
		{"DELETE FROM t WHERE a = 1 SETTINGS lightweight_deletes_sync = 2", "lightweight_deletes_sync", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.DeleteStatement).Extras.ClickHouseDelete.Settings
		}},
		{"CREATE VIEW v AS (SELECT 1) SETTINGS max_threads = 1", "max_threads", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.CreateViewStatement).QuerySettings
		}},
		{"DESCRIBE TABLE (SELECT 1) SETTINGS describe_compact_output = 1", "describe_compact_output", func(s ast.Statement) []ast.QuerySetting {
			return s.(*ast.DescribeStatement).Settings
		}},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseClickHouseSelect(t, tc.sql)
			defer ast.ReleaseAST(tree)
			stmt := tree.Statements[0]
			settings := tc.settings(stmt)
			if len(settings) != 1 || settings[0].Name != tc.name || settings[0].Value == nil || settings[0].Pos.IsZero() {
				t.Fatalf("unexpected settings: %#v", settings)
			}
			found := false
			ast.Inspect(stmt, func(n ast.Node) bool {
				found = found || n == settings[0].Value
				return true
			})
			if !found {
				t.Fatal("setting value is missing from AST traversal")
			}
			rejectClickHouseStatementElsewhere(t, tc.sql)
		})
	}
}

func TestClickHouseDeleteOnCluster(t *testing.T) {
	const sql = "DELETE FROM t ON CLUSTER 'prod.cluster' WHERE a = 1"
	tree := parseClickHouseSelect(t, sql)
	defer ast.ReleaseAST(tree)
	stmt := tree.Statements[0].(*ast.DeleteStatement)
	cluster, ok := stmt.Extras.ClickHouseDelete.OnCluster.(*ast.LiteralValue)
	if !ok || cluster.Value != "prod.cluster" || !slices.Contains(stmt.Children(), ast.Node(cluster)) {
		t.Fatalf("unexpected cluster: %#v", stmt.Extras.ClickHouseDelete.OnCluster)
	}
	rejectClickHouseStatementElsewhere(t, sql)
}

func rejectClickHouseStatementElsewhere(t *testing.T, sql string, alsoAccepted ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite,
		keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift,
		keywords.DialectDuckDB, keywords.DialectGeneric,
	} {
		if slices.Contains(alsoAccepted, d) {
			continue
		}
		tree, err := gosqlx.ParseWithDialect(sql, d)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepts ClickHouse statement %q", d, sql)
		}
	}
}

func TestClickHouseStatementSettingsVariants(t *testing.T) {
	t.Run("drop output before settings", func(t *testing.T) {
		const sql = "DROP TABLE t NO DELAY FORMAT Null SETTINGS max_threads = 1"
		tree := parseClickHouseSelect(t, sql)
		defer ast.ReleaseAST(tree)
		s := tree.Statements[0].(*ast.DropStatement)
		if !s.NoDelay || s.Sync || len(s.Settings) != 1 || s.OutputFormat == nil ||
			s.OutputFormat.Name != "Null" || !s.OutputFormat.BeforeSettings || s.SQL() != sql {
			t.Fatalf("unexpected DROP tree: %#v", s)
		}
		rejectClickHouseStatementElsewhere(t, sql)
	})
	t.Run("delete partition and cluster", func(t *testing.T) {
		const sql = "DELETE FROM t ON CLUSTER c IN PARTITION ID 'p' WHERE a = 1 SETTINGS max_threads = 1"
		tree := parseClickHouseSelect(t, sql)
		defer ast.ReleaseAST(tree)
		s := tree.Statements[0].(*ast.DeleteStatement)
		opts := s.Extras.ClickHouseDelete
		if opts.PartitionMode != ast.CHPartitionID || opts.PartitionExpr.(*ast.LiteralValue).Value != "p" ||
			opts.OnCluster.TokenLiteral() != "c" || len(opts.Settings) != 1 || s.SQL() != sql {
			t.Fatalf("unexpected DELETE tree: %#v", opts)
		}
		rejectClickHouseStatementElsewhere(t, sql)
	})
	t.Run("insert source settings inside parentheses", func(t *testing.T) {
		const sql = "INSERT INTO t (SELECT 1 SETTINGS max_threads = 1)"
		tree := parseClickHouseSelect(t, sql)
		defer ast.ReleaseAST(tree)
		s := tree.Statements[0].(*ast.InsertStatement)
		group := s.Query.(*ast.SelectStatement)
		if len(group.Settings) != 1 || group.Settings[0].Name != "max_threads" || s.SQL() != sql {
			t.Fatalf("unexpected INSERT SELECT SQL: %s", s.SQL())
		}
		rejectClickHouseStatementElsewhere(t, sql)
	})
	for _, sql := range []string{
		"DROP MATERIALIZED VIEW v SETTINGS max_threads = 1",
		"DELETE FROM t AS alias WHERE a = 1 SETTINGS max_threads = 1",
		"DELETE FROM t IN PARTITION 1 ON CLUSTER c WHERE a = 1",
		"DELETE FROM t WHERE a = 1 SETTINGS max_threads = 1 FORMAT Null",
		"INSERT INTO t (SELECT 1) SETTINGS max_threads = 1",
		"INSERT INTO t SELECT 1 FORMAT Null SETTINGS max_threads = 1",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectClickHouse)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("accepted unsupported clause placement: %q", sql)
		}
	}
}
