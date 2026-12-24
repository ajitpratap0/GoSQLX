// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// These digests are an independent oracle captured at c39f5857. To reproduce,
// overlay changed production files with their git show c39f5857 contents,
// exclude new production files, and run TestTSQLS4Differential. Parse errors
// are exact. Transpilation compares acceptance and successful output; refusal
// wording may change as typed leaves become visible.
func TestTSQLS4Differential(t *testing.T) {
	inputs := []string{
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS BEGIN print 1+1; END",
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS IF 1 = 1 print 1+1",
		"EXEC [a.b].c", "EXECUTE AS LOGIN = 'app' WITH NO REVERT",
		"SET @i=1", "SET @i = (SELECT MAX(id) FROM t)", "PRINT [Foo]", "PRINT \"Foo\"",
	}
	for _, root := range []string{"../../../testdata/realworld/sqlserver", "testdata"} {
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && filepath.Ext(path) == ".sql" {
				b, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				inputs = append(inputs, string(b))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	leaves := []string{
		"DECLARE @X int = 1", "DECLARE @X AS [int]", "DECLARE @T TABLE (id int PRIMARY KEY)", "DECLARE @c CURSOR", "DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT x FROM t",
		"SET @X = 1", "SET @X += 2", "SET @X -= 2", "SET @X *= 2", "SET @X /= 2", "SET @X %= 2", "SET @X &= 2", "SET @X |= 2", "SET @X ^= 2",
		"SET @c = CURSOR LOCAL FOR SELECT x FROM t", "SET NOCOUNT ON", "PRINT N'hello'", "RETURN", "RETURN @X+1", "THROW", "THROW 50000, N'bad', 1",
		"RAISERROR(N'bad %s',16,1,N'arg') WITH NOWAIT, LOG", "WAITFOR DELAY '00:00:01'", "WAITFOR TIME @t",
		"EXEC dbo.p", "EXECUTE @m @x=1, @y=@v OUTPUT", "EXEC @r = dbo.p DEFAULT, @x OUTPUT", "EXEC (N'SELECT '+ @x) AT [remote]", "EXECUTE ('SELECT ?', @x) AS USER = 'u'", "EXEC p WITH RECOMPILE",
		"DECLARE", "SET @x =", "PRINT (1,2)+", "RETURN (", "THROW 1,2", "RAISERROR(1)", "WAITFOR RECEIVE", "EXEC", "EXECUTE (",
		"PRINT 'xp_cmdshell'", "EXEC xp_cmdshell 'dir'", "PRINT ' OR 1=1 --'", "RETURN (SELECT x FROM t WHERE 1=1)",
	}
	for _, leaf := range leaves {
		for _, wrapper := range []string{"%s", "BEGIN %s; END", "BEGIN TRY %s; END TRY BEGIN CATCH PRINT 0; END CATCH", "IF @x=1 %s ELSE PRINT 0", "WHILE @x=1 %s"} {
			sql := fmt.Sprintf(wrapper, leaf)
			inputs = append(inputs, sql, sql+"; SELECT 2", strings.ReplaceAll(sql, " ", "\n"))
		}
	}
	for _, dialect := range []keywords.SQLDialect{keywords.DialectSQLServer, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectGeneric, keywords.DialectSQLite, keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectClickHouse, keywords.DialectMariaDB} {
		h := sha256.New()
		for _, sql := range inputs {
			tree, err := parser.ParseWithDialect(sql, dialect)
			record := map[string]any{"sql": sql}
			if err != nil {
				record["error"] = err.Error()
			}
			if tree != nil {
				record["starts"] = tree.StatementStarts
				record["ends"] = tree.StatementEnds
				kinds := []string{}
				var visit func(ast.Node)
				visit = func(n ast.Node) {
					if s, ok := n.(ast.Statement); ok {
						kind := ast.StatementKind(s)
						kinds = append(kinds, kind)
						switch kind {
						case "DECLARE", "SET", "PRINT", "RETURN", "THROW", "RAISERROR", "WAITFOR", "EXEC", "EXECUTE":
							return
						}
					}
					for _, child := range n.Children() {
						visit(child)
					}
				}
				for _, s := range tree.Statements {
					visit(s)
				}
				record["kinds"] = kinds
				record["security"] = security.NewScanner().Scan(tree)
			}
			for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeFolded, fingerprint.ModeLegacy} {
				fp, e := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: dialect, Mode: mode})
				key := fmt.Sprintf("fingerprint_%d", mode)
				record[key] = fp
				if e != nil {
					record[key+"_error"] = e.Error()
				}
			}
			if dialect == keywords.DialectSQLServer {
				for _, target := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectPostgreSQL, keywords.DialectSQLite, keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectClickHouse, keywords.DialectMariaDB} {
					output, e := transpiler.Transpile(sql, dialect, target)
					result := []any{output}
					if e != nil {
						result = append(result, "refused")
					}
					record["transpile_"+string(target)] = result
				}
			}
			data, e := json.Marshal(record)
			if e != nil {
				t.Fatal(e)
			}
			h.Write(data)
			ast.ReleaseAST(tree)
		}
		got := fmt.Sprintf("%x", h.Sum(nil))
		want := map[keywords.SQLDialect]string{
			keywords.DialectGeneric:    "4c1516f15ebbb3982592b216e9fb63540d346767a529e8041fe9c7c3b1101bf6",
			keywords.DialectSQLite:     "f595348ab3c2e6d0cb3050d61bb7ad79bc8a80030b746b772999376238184866",
			keywords.DialectOracle:     "0cd76a06bc2b52efdf74edcd46ac7519f990b3028aa74626372fb072ef26f725",
			keywords.DialectSnowflake:  "a43d9a196dd913cb2a6890b36d183ae3bba1c7091e8207538ca3bcb58bcbb28e",
			keywords.DialectBigQuery:   "47e694d23c4c7dec5586296f7f6daf00f4994470f37ce5939958abb8eed1df81",
			keywords.DialectRedshift:   "c87aa6ef4b0ecab44a3eb15389dabeb482dec884607f76d609151174bfb08997",
			keywords.DialectClickHouse: "756eff33ec82205e18f0595636dc90d8eea6fde1c1141e89368a99fa3d0ad34f",
			keywords.DialectMariaDB:    "048976534068cc801dbf72eb262c5e838dba317ca93b3d92c265f2843b0b90e3",
			keywords.DialectSQLServer:  "c3189e203267f2c08d2ec67d72c1a171e996090437339d5277f9f0a9175589df",
			keywords.DialectPostgreSQL: "e4568cd58bcc02d7a664cbe18b7b19b810c0896dcb1e73d87eb09043a3f948d1",
			keywords.DialectMySQL:      "cdd2eff9753cd307d580737caed1720e9122ea4da02f1a14b9d157d2b2addc6c",
		}[dialect]
		if got != want {
			t.Errorf("%s parity over %d inputs = %s, want %s", dialect, len(inputs), got, want)
		}
	}
}
