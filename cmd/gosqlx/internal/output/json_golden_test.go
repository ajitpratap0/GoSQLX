// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package output

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// The goldens in testdata pin the exact bytes of the CLI's JSON and SARIF
// output on the default Go 1.27 encoding/json engine (v1 API on the v2
// engine). The inputs exercise what differs between v1 and v2 defaults:
// HTML-sensitive characters, invalid UTF-8, omitempty on numbers, floats and
// map key order. With GOEXPERIMENT=nojsonv2 the bytes are the same except one
// documented difference, which goldenWant applies (see json_golden_*_test.go).
//
// Regenerate with: GOSQLX_UPDATE_GOLDEN=1 go test -run TestJSONGolden ./cmd/gosqlx/internal/output

// goldenErrMsg holds HTML-sensitive characters, quotes and invalid UTF-8.
const goldenErrMsg = "parsing failed: unexpected <EOF> & \"quote\" after '\xff\xfe' near \u2028"

func TestJSONGolden(t *testing.T) {
	// The golden must not change with every release.
	prev := ParserVersion
	ParserVersion = "0.0.0-test"
	t.Cleanup(func() { ParserVersion = prev })
	validation := &ValidationResult{
		TotalFiles:   3,
		ValidFiles:   1,
		InvalidFiles: 2,
		TotalBytes:   4097,
		Duration:     1234567 * time.Microsecond,
		Files: []FileValidationResult{
			{Path: "ok.sql", Valid: true, Size: 4096},
			{Path: "dir/<bad>&.sql", Valid: false, Size: 1, Error: &testError{msg: goldenErrMsg}},
			{Path: "tok.sql", Valid: false, Error: &testError{msg: "tokenization failed: unterminated string at line 2, column 7"}},
		},
	}

	cases := []struct {
		name string
		gen  func(t *testing.T) ([]byte, error)
	}{
		{"parse_success.json", func(t *testing.T) ([]byte, error) {
			sql := "WITH c AS (SELECT id FROM t) SELECT DISTINCT a, ROW_NUMBER() OVER (PARTITION BY b ORDER BY c) FROM c WHERE a > 1 GROUP BY a, b ORDER BY a LIMIT 5; INSERT INTO t (a) VALUES ('<x>&y'); UPDATE t SET a = 1 WHERE b = 2; DELETE FROM t"
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.Tokenize([]byte(sql))
			if err != nil {
				t.Fatalf("tokenize: %v", err)
			}
			astObj, err := parser.NewParser().ParseFromModelTokens(tokens)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(astObj)
			return FormatParseJSON(astObj, "q<1>&.sql", true, tokens, len(tokens), nil)
		}},
		{"parse_error.json", func(*testing.T) ([]byte, error) {
			return FormatParseErrorJSON(&testError{msg: goldenErrMsg}, "stdin")
		}},
		{"validation_stats.json", func(*testing.T) ([]byte, error) {
			return FormatValidationJSON(validation, []string{"ok.sql", "dir/<bad>&.sql", "tok.sql"}, true)
		}},
		{"validation.sarif", func(*testing.T) ([]byte, error) {
			return FormatSARIF(validation, "1.0.0")
		}},
	}

	update := os.Getenv("GOSQLX_UPDATE_GOLDEN") == "1"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.gen(t)
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			path := filepath.Join("testdata", tc.name)
			if update {
				if err := os.MkdirAll("testdata", 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (regenerate with GOSQLX_UPDATE_GOLDEN=1): %v", err)
			}
			want = goldenWant(want)
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs from golden\n--- got ---\n%s\n--- want ---\n%s", tc.name, got, want)
			}
		})
	}
}
