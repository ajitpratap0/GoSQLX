// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// The semantic rewrites of #1050 live in this package; their behaviour is
// checked here through the public Transpile API.

const (
	dMySQL      = keywords.DialectMySQL
	dMariaDB    = keywords.DialectMariaDB
	dPostgres   = keywords.DialectPostgreSQL
	dSQLite     = keywords.DialectSQLite
	dSQLServer  = keywords.DialectSQLServer
	dOracle     = keywords.DialectOracle
	dSnowflake  = keywords.DialectSnowflake
	dClickHouse = keywords.DialectClickHouse
	dGeneric    = keywords.DialectGeneric
	dBigQuery   = keywords.DialectBigQuery
	dRedshift   = keywords.DialectRedshift
)

// gapCase is one transpile expectation: want is the exact output, or refusal
// a substring of the *UnsupportedConstructError the target must raise.
type gapCase struct {
	name     string
	from, to keywords.SQLDialect
	sql      string
	want     string
	refusal  string
}

func runGapCases(t *testing.T, cases []gapCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
			if tc.want != "" {
				if err != nil {
					t.Fatalf("Transpile(%s -> %s) error: %v", tc.from, tc.to, err)
				}
				if out != tc.want {
					t.Fatalf("Transpile(%s -> %s)\n got: %s\nwant: %s", tc.from, tc.to, out, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("Transpile(%s -> %s) = %q, want a refusal", tc.from, tc.to, out)
			}
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %T (%v) is not an *UnsupportedConstructError", err, err)
			}
			if uc.Target != tc.to {
				t.Errorf("Target = %q, want %q", uc.Target, tc.to)
			}
			if !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("error %q does not contain %q", err, tc.refusal)
			}
		})
	}
}
