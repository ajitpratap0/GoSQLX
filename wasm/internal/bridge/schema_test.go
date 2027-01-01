// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"encoding/json"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/bindcore"
)

const schemaDDL = "CREATE TABLE users (id INT, name TEXT)"

// The hand-written encoders give the JSON that encoding/json gives for the
// same result, which is what the C binding returns.
func TestSchemaJSONMatchesBindcore(t *testing.T) {
	for _, sql := range []string{
		"", "SELECT 1", "SELECT * FROM users", "SELECT name AS \"a<b\", missing, 1 FROM users WHERE id = 1",
		"DELETE FROM users", "SELECT id FROM nowhere",
	} {
		advice, err := bindcore.Optimize(sql, "")
		if err != nil {
			t.Fatal(err)
		}
		assertResponseJSON(t, OptimizeJSON(sql, ""), advice)
		report, err := bindcore.CheckSchema(sql, schemaDDL, "")
		if err != nil {
			t.Fatal(err)
		}
		assertResponseJSON(t, CheckSchemaJSON(sql, schemaDDL, ""), report)
		lineage, err := bindcore.Lineage(sql, schemaDDL, "")
		if err != nil {
			t.Fatal(err)
		}
		assertResponseJSON(t, LineageJSON(sql, schemaDDL, ""), lineage)
	}
}

func TestSchemaJSONFailures(t *testing.T) {
	const bad = "SELECT 'é' FROM"
	for _, tc := range []struct {
		name, got, source string
		column            int
	}{
		{"sql", OptimizeJSON(bad, ""), "sql", 16},
		{"sql with schema", CheckSchemaJSON(bad, schemaDDL, ""), "sql", 16},
		{"schema", LineageJSON("SELECT 1", "CREATE TABLE (", ""), "schema", 14},
		{"no table", CheckSchemaJSON("SELECT 1", "SELECT 1", ""), "schema", 0},
		{"dialect", OptimizeJSON("SELECT 1", "nope"), "dialect", 0},
	} {
		var got struct {
			Error  string     `json:"error"`
			Source string     `json:"source"`
			Span   *ErrorSpan `json:"error_span"`
		}
		if err := json.Unmarshal([]byte(tc.got), &got); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		column := 0
		if got.Span != nil {
			column = got.Span.Column
		}
		if got.Error == "" || got.Source != tc.source || column != tc.column {
			t.Errorf("%s: %s", tc.name, tc.got)
		}
	}
}
