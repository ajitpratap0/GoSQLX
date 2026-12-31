// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/goldens"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Pin the Oracle real-world outputs at 84bbf293 before adding PL/SQL
// analysis. These digests include the output or error of every operation.
func TestOracleRealworldRoutineParity(t *testing.T) {
	const dialect = keywords.DialectOracle
	format, split, fingerprints, scan, transpile, boundaries := sha256.New(), sha256.New(), sha256.New(), sha256.New(), sha256.New(), sha256.New()
	opts := gosqlx.DefaultFormatOptions()
	scanner := security.NewScanner()
	files, err := filepath.Glob("../../testdata/realworld/oracle/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("Oracle corpus: %v (%d files)", err, len(files))
	}
	outcome := func(h hash.Hash, out string, err error) {
		t.Helper()
		if err != nil {
			oracleParityRecord(t, h, [2]string{out, err.Error()})
		} else {
			oracleParityRecord(t, h, [2]string{out, ""})
		}
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sql := string(raw)
		oracleParityRecord(t, split, gosqlx.SplitScript(sql, string(dialect)))
		stmts := gosqlx.SplitStatements(sql, string(dialect))
		oracleParityRecord(t, split, stmts)
		out, err := gosqlx.FormatWithDialect(sql, opts, dialect)
		outcome(format, out, err)
		for _, input := range append([]string{sql}, stmts...) {
			tree, err := gosqlx.ParseWithDialect(input, dialect)
			if err != nil {
				oracleParityRecord(t, boundaries, err.Error())
				oracleParityRecord(t, scan, err.Error())
			} else {
				oracleParityRecord(t, boundaries, len(tree.Statements))
				for _, statement := range tree.Statements {
					writer, ok := statement.(interface{ SQL() string })
					if !ok {
						t.Fatalf("no SQL writer for %T", statement)
					}
					oracleParityRecord(t, boundaries, [3]string{fmt.Sprintf("%T", statement), ast.StatementKind(statement), writer.SQL()})
				}
				oracleParityRecord(t, boundaries, tree.ExecuteSlashPositions)
				oracleParityRecord(t, scan, scanner.Scan(tree))
				ast.ReleaseAST(tree)
			}
			oracleParityRecord(t, scan, scanner.ScanSQL(input))
			for _, mode := range []fingerprint.Mode{fingerprint.ModeLegacy, fingerprint.ModeTokens, fingerprint.ModeFolded} {
				for _, d := range []keywords.SQLDialect{"", dialect} {
					fpOpts := fingerprint.Options{Mode: mode, Dialect: d}
					out, err := fingerprint.FingerprintWithOptions(input, fpOpts)
					outcome(fingerprints, out, err)
					out, err = fingerprint.NormalizeWithOptions(input, fpOpts)
					outcome(fingerprints, out, err)
				}
			}
			for _, target := range goldens.TranspileDialects() {
				out, err := transpiler.Transpile(input, dialect, target)
				outcome(transpile, out, err)
			}
		}
	}
	for _, tc := range []struct {
		name string
		hash hash.Hash
		want string
	}{
		{"format", format, "ddc5daec00d0b9398a428611682168a3ebeccaee7cece702f11bba361acb6ee4"},
		{"split", split, "fc3140e087b9bdb62b71d1c7adb55214a03af48760a435d2721d5a17ee64911e"},
		{"fingerprints", fingerprints, "3cf235d393f595e9935473ab64679c91501413929ec50ea63596659d0d35dc60"},
		{"security", scan, "471c6e3ed7dce287dc7a17e30d06fd17a82ae45b47da6103940a0a68ab60d869"},
		{"transpile", transpile, "e8c934a987148e631d4cca02d100d5d094f8df2b656a1ed5f6f3d14a9d124e68"},
		{"boundaries and SQL", boundaries, "3d435ceb1bcef19a6ffd94bc99ff4c70bb4bb356886d082f34f3e75a6e7addd4"},
	} {
		if got := fmt.Sprintf("%x", tc.hash.Sum(nil)); got != tc.want {
			t.Errorf("%s digest %s, want %s", tc.name, got, tc.want)
		}
	}
}

func oracleParityRecord(t *testing.T, h hash.Hash, record any) {
	t.Helper()
	if err := json.NewEncoder(h).Encode(record); err != nil {
		t.Fatal(err)
	}
}
