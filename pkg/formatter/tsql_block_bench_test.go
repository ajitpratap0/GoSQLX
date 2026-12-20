// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// tsqlBlockBenchFiles are the SQL Server real-world files whose typed
// procedural statements BenchmarkFormatTSQLBlock measures.
var tsqlBlockBenchFiles = map[string]bool{
	"08_procs_batches.sql":         true,
	"11_batches_no_semicolons.sql": true,
}

// isTSQLBlockBenchStmt reports whether stmt is a typed BEGIN ... END block, a
// TRY ... CATCH pair, or a CREATE TRIGGER, the statements whose formatting
// runs the typed T-SQL procedural path.
func isTSQLBlockBenchStmt(stmt ast.Statement) bool {
	switch stmt.(type) {
	case *ast.BlockStatement, *ast.TryCatchStatement, *ast.CreateTriggerStatement:
		return true
	}
	return false
}

// BenchmarkFormatTSQLBlock measures gosqlx.FormatWithDialect (tokenize, parse,
// render) in SQL Server on the TRY/CATCH, BEGIN ... END and CREATE TRIGGER
// statements of testdata/realworld/sqlserver/08_procs_batches.sql and
// 11_batches_no_semicolons.sql, one sub-benchmark per statement key.
func BenchmarkFormatTSQLBlock(b *testing.B) {
	set, err := benchcorpus.Default()
	if err != nil {
		b.Fatalf("load benchmark corpus: %v", err)
	}
	opts := gosqlx.DefaultFormatOptions()
	d := keywords.DialectSQLServer
	n := 0
	for _, st := range set.RealWorld(string(d)) {
		if !tsqlBlockBenchFiles[path.Base(st.File)] {
			continue
		}
		tree, err := gosqlx.ParseWithDialect(st.SQL, d)
		if err != nil {
			continue
		}
		typed := len(tree.Statements) == 1 && isTSQLBlockBenchStmt(tree.Statements[0])
		ast.ReleaseAST(tree)
		if !typed {
			continue
		}
		if _, err := gosqlx.FormatWithDialect(st.SQL, opts, d); err != nil {
			continue
		}
		n++
		sql := st.SQL
		b.Run(path.Base(st.File)+"#"+strconv.Itoa(st.Index), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				out, err := gosqlx.FormatWithDialect(sql, opts, d)
				if err != nil {
					b.Fatal(err)
				}
				renderSink = out
			}
		})
	}
	if n == 0 {
		b.Fatal("no typed T-SQL block statements in the SQL Server corpus")
	}
}

// tsqlManyBlocks returns a SQL Server script of n top-level IF ... BEGIN ...
// END blocks with lower-case words.
func tsqlManyBlocks(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString("if @x = 1 begin select colA, colB from dbo.someTable where colC = 1; end\n")
	}
	return sb.String()
}

// BenchmarkTSQLManyBlocks measures gosqlx.ParseWithDialect and
// gosqlx.FormatWithDialect in SQL Server on scripts of many top-level
// blocks. The per-block work must stay constant as the script grows: the
// time per op of blocks=800 should be about 8 times that of blocks=100.
func BenchmarkTSQLManyBlocks(b *testing.B) {
	d := keywords.DialectSQLServer
	opts := gosqlx.DefaultFormatOptions()
	for _, n := range []int{100, 800, 4000} {
		sql := tsqlManyBlocks(n)
		b.Run("parse/blocks="+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				tree, err := gosqlx.ParseWithDialect(sql, d)
				if err != nil {
					b.Fatal(err)
				}
				ast.ReleaseAST(tree)
			}
		})
		if n > 800 {
			continue
		}
		b.Run("format/blocks="+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				out, err := gosqlx.FormatWithDialect(sql, opts, d)
				if err != nil {
					b.Fatal(err)
				}
				renderSink = out
			}
		})
	}
}
