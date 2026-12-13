// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// withMergeInputs are WITH ... MERGE statements PostgreSQL 17 and SQL Server
// run (#1049).
var withMergeInputs = []string{
	"WITH s AS (SELECT id FROM src WHERE k = 1) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET x = 1",
	"WITH s (id) AS (SELECT id FROM src), u AS (SELECT id FROM s) MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE WHEN NOT MATCHED THEN INSERT (id) VALUES (u.id)",
}

// TestWithMerge_RoundTrip: a WITH clause before MERGE is kept by SQL(), the
// formatters (readable and compact) and metadata extraction, in the dialects
// whose engines accept it.
func TestWithMerge_RoundTrip(t *testing.T) {
	for _, d := range []keywords.SQLDialect{"", keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectSQLServer} {
		for _, in := range withMergeInputs {
			tree, err := ParseWithDialect(in, d)
			if err != nil {
				t.Fatalf("%q: parse %q: %v", d, in, err)
			}
			m, ok := tree.Statements[0].(*ast.MergeStatement)
			if !ok || m.With == nil || len(m.With.CTEs) == 0 {
				t.Fatalf("%q: want a MergeStatement with its WITH clause, got %T", d, tree.Statements[0])
			}
			sql := tree.SQL()
			if !strings.HasPrefix(sql, "WITH s ") {
				t.Errorf("%q SQL() lost the WITH clause: %s", d, sql)
			}
			again, err := ParseWithDialect(sql, d)
			if err != nil || again.SQL() != sql {
				t.Errorf("%q SQL() does not round-trip (%v):\n%s", d, err, sql)
			}
			for _, opts := range []FormatOptions{DefaultFormatOptions(), {}} {
				out, err := FormatWithDialect(in, opts, d)
				if err != nil {
					t.Fatalf("%q format: %v", d, err)
				}
				back, err := ParseWithDialect(out, d)
				if err != nil || !strings.EqualFold(back.SQL(), sql) {
					t.Errorf("%q formatted output parses differently (%v):\n%s", d, err, out)
				}
				if twice, err := FormatWithDialect(out, opts, d); err != nil || twice != out {
					t.Errorf("%q format not idempotent (%v):\n%s\n%s", d, err, out, twice)
				}
			}
			meta := ExtractMetadata(tree)
			if !slices.Contains(meta.Tables, "src") || !slices.Contains(meta.Tables, "t") || slices.Contains(meta.Tables, "s") || slices.Contains(meta.Tables, "u") {
				t.Errorf("%q metadata tables = %v; want src and t, not the CTE names", d, meta.Tables)
			}
			found := false
			ast.Inspect(tree, func(n ast.Node) bool {
				if tn, ok := n.(*ast.TableReference); ok && tn.Name == "src" {
					found = true
				}
				return true
			})
			if !found {
				t.Errorf("%q: ast.Inspect does not reach the CTE body", d)
			}
		}
	}
}

// TestWithMerge_Rejected: Oracle 23ai (ORA-00928) and the dialects without
// MERGE before WITH keep rejecting it, and no dialect accepts WITH RECURSIVE
// before MERGE (PostgreSQL: "WITH RECURSIVE is not supported for MERGE").
func TestWithMerge_Rejected(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectBigQuery, keywords.DialectRedshift} {
		if _, err := ParseWithDialect(withMergeInputs[0], d); err == nil {
			t.Errorf("%q accepts WITH ... MERGE", d)
		}
	}
	const recursive = "WITH RECURSIVE s (id) AS (SELECT 1) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE"
	for _, d := range []keywords.SQLDialect{"", keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectSQLServer} {
		if _, err := ParseWithDialect(recursive, d); err == nil {
			t.Errorf("%q accepts WITH RECURSIVE ... MERGE", d)
		}
	}
}
