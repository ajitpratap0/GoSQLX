// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestSchemaExports(t *testing.T) {
	ddl := new("CREATE TABLE users (id INT, name TEXT)")
	bad, unknown := new("SELEC 1"), new("nope")
	for _, tc := range []struct {
		name string
		got  string
		want []string
	}{
		{"optimize", optimizeRaw(new("SELECT * FROM users"), nil), []string{`"success":true`, `"score":`, `"rule_id":"OPT-001"`}},
		{"optimize bad SQL", optimizeRaw(bad, nil), []string{`"success":false`, `"error_line":1`}},
		{"optimize unknown dialect", optimizeRaw(new("SELECT 1"), unknown), []string{`"success":false`, `"error_code":"E4002"`}},
		{"check", checkSchemaRaw(new("SELECT id FROM users"), ddl, nil), []string{`{"success":true,"valid":true,"issues":[]}`}},
		{"check finds a missing column", checkSchemaRaw(new("SELECT age FROM users"), ddl, nil), []string{`"success":true`, `"valid":false`, `"severity":"error"`, "age"}},
		{"check bad SQL", checkSchemaRaw(bad, ddl, nil), []string{`"success":false`, `"error_line":1`}},
		{"check bad schema", checkSchemaRaw(new("SELECT 1"), new("CREATE TABLE ("), nil), []string{`"success":false`, `"error_code":"INVALID_SCHEMA"`}},
		{"check unknown dialect", checkSchemaRaw(new("SELECT 1"), ddl, unknown), []string{`"error_code":"E4002"`}},
		{"lineage", lineageRaw(new("SELECT name AS n FROM users"), ddl, nil), []string{`{"success":true,"complete":true,"outputs":[{"ordinal":1,"name":"n","resolved":true,"inputs":[{"schema":"default","table":"users","column":"name"}]}],"issues":[]}`}},
		{"lineage no schema", lineageRaw(new("SELECT 1"), nil, nil), []string{`"error_code":"INVALID_SCHEMA"`}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.got, want) {
				t.Errorf("%s: %s does not hold %s", tc.name, tc.got, want)
			}
		}
	}
}
