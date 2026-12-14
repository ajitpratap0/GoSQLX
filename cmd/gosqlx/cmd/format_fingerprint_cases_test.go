// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormat_CLIKeepsFingerprint covers spellings the CLI's keyword-case
// and source-case passes used to change (#1049): a name delimited in the
// source but written bare keeps its letter case, and a keyword used as a
// named-argument name stays bare in lower-case output.
func TestFormat_CLIKeepsFingerprint(t *testing.T) {
	cases := []struct {
		name, dialect, sql string
	}{
		{"delimited name read bare", "sqlserver", `SELECT t."ID", t."Name" FROM "DB"."SCH"."T" AS t`},
		{"delimited names counted in case pairing", "snowflake", "SELECT id FROM users;\nSELECT \"id\" FROM \"PUBLIC\".\"USERS\""},
		{"keyword named arguments", "snowflake", "SELECT f.value FROM t, LATERAL FLATTEN(input => t.p, OUTER => TRUE, RECURSIVE => FALSE) f"},
		{"keyword path element", "snowflake", "SELECT t.p : LIST FROM t"},
	}
	modes := map[string]CLIFormatterOptions{
		"upper": {IndentSize: 2, Uppercase: true},
		"lower": {IndentSize: 4},
	}
	for _, tc := range cases {
		for modeName, mode := range modes {
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				opts := fingerprint.Options{Dialect: keywords.SQLDialect(tc.dialect)}
				want, err := fingerprint.FingerprintWithOptions(tc.sql, opts)
				if err != nil {
					t.Fatalf("fingerprint of input: %v", err)
				}
				mode.Dialect = tc.dialect
				out, err := formatWith(tc.sql, mode)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				got, err := fingerprint.FingerprintWithOptions(out, opts)
				if err != nil {
					t.Fatalf("fingerprint of output: %v", err)
				}
				if got != want {
					in, _ := fingerprint.NormalizeWithOptions(tc.sql, opts)
					norm, _ := fingerprint.NormalizeWithOptions(out, opts)
					t.Fatalf("fingerprint changed\ninput:  %s\noutput: %s", in, norm)
				}
			})
		}
	}
}

// TestBigQueryHashComment pins which statements the corpus harness exempts
// from the fingerprint comparison: only a BigQuery '#' comment, never a '#'
// inside a string, quoted name or other comment.
func TestBigQueryHashComment(t *testing.T) {
	cases := []struct {
		dialect, sql string
		want         bool
	}{
		{"bigquery", "SELECT 1 # note", true},
		{"bigquery", "SELECT a FROM t\n# note\nWHERE b = 1", true},
		{"bigquery", "SELECT 'Brand#23'", false},
		{"bigquery", `SELECT "a#b", ` + "`p.d#s.t`", false},
		{"bigquery", `SELECT '''x # y''', r'\'#'`, false},
		{"bigquery", "SELECT 1 -- a # b\n", false},
		{"bigquery", "SELECT /* # */ 1", false},
		{"bigquery", "SELECT 'it\\'s' # c", true},
		{"mysql", "SELECT 1 # note", false},
	}
	for _, tc := range cases {
		if got := bigQueryHashComment(tc.sql, tc.dialect); got != tc.want {
			t.Errorf("bigQueryHashComment(%q, %s) = %v, want %v", tc.sql, tc.dialect, got, tc.want)
		}
	}
}
