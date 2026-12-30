// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A delimited word is a name where the bare word starts a clause.
func TestQuotedClauseWordsAreAliases(t *testing.T) {
	for word, dialects := range map[string][]keywords.SQLDialect{
		"window": {keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer, keywords.DialectOracle,
			keywords.DialectClickHouse},
		"qualify":         {keywords.DialectSnowflake, keywords.DialectClickHouse},
		"settings":        {keywords.DialectClickHouse},
		"match_recognize": {keywords.DialectSnowflake, keywords.DialectOracle},
		"minus":           {keywords.DialectSnowflake, keywords.DialectOracle},
	} {
		for _, d := range dialects {
			q := `"` + word + `"`
			if d == keywords.DialectMySQL {
				q = "`" + word + "`"
			}
			for _, sql := range []string{
				"SELECT a FROM t " + q,
				"SELECT a FROM t " + q + " WHERE a = 1",
				"SELECT a " + q + " FROM t",
				"SELECT a FROM (SELECT a FROM t) " + q,
				"SELECT * FROM t JOIN u " + q + " ON 1 = 1",
			} {
				tree, err := ParseWithDialect(sql, d)
				if err != nil {
					t.Errorf("%s: %s: %v", d, sql, err)
					continue
				}
				ast.ReleaseAST(tree)
			}
		}
	}
}

// RESET and AUTO_INCREMENT are keywords of single statements that no engine
// reserves; SQLite reserves AUTOINCREMENT.
func TestResetAndAutoIncrementAreNames(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer} {
		for _, w := range []string{"reset", "auto_increment"} {
			for _, sql := range []string{
				"SELECT " + w + ", t." + w + " FROM t WHERE " + w + " = 1",
				"UPDATE t SET " + w + " = 1",
				"CREATE TABLE " + w + " (" + w + " INT)",
			} {
				tree, err := ParseWithDialect(sql, d)
				if err != nil {
					t.Errorf("%s: %s: %v", d, sql, err)
					continue
				}
				ast.ReleaseAST(tree)
			}
		}
	}
	if tree, err := ParseWithDialect("SELECT autoincrement FROM t", keywords.DialectSQLite); err == nil {
		ast.ReleaseAST(tree)
		t.Error("SQLite: bare autoincrement parsed")
	}
}
