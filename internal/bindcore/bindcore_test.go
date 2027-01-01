// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package bindcore

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const ddl = "CREATE TABLE users (id INT, name TEXT); CREATE TABLE orders (id INT, user_id INT, total INT)"

func TestOptimize(t *testing.T) {
	got, err := Optimize("SELECT * FROM users", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Score >= 100 || got.Complexity != "simple" || len(got.Suggestions) == 0 || got.Suggestions[0].RuleID != "OPT-001" {
		t.Errorf("Optimize = %+v", got)
	}
}

func TestBlankInput(t *testing.T) {
	if got, err := Optimize(" -- nothing\n", ""); err != nil || got.Score != 100 || len(got.Suggestions) != 0 {
		t.Errorf("Optimize = %+v, %v", got, err)
	}
	if got, err := CheckSchema(";", ddl, ""); err != nil || !got.Valid {
		t.Errorf("CheckSchema = %+v, %v", got, err)
	}
}

func TestCheckSchema(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT id, name FROM users":           "",
		"SELECT email FROM users":              "email",
		"SELECT id FROM missing":               "missing",
		"SELECT u.id FROM users u WHERE u.x=1": "x",
	} {
		got, err := CheckSchema(sql, ddl, "")
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		if got.Valid != (want == "") || want != "" && !strings.Contains(got.Issues[0].Message, want) {
			t.Errorf("%s: %+v", sql, got)
		}
	}
	// A warning alone does not fail the check.
	got, err := CheckSchema("WITH RECURSIVE r AS (SELECT id FROM users UNION ALL SELECT id FROM r) SELECT id FROM r", ddl, "")
	if err != nil || !got.Valid || len(got.Issues) == 0 || got.Issues[0].Severity != "warning" {
		t.Errorf("recursive query: %+v, %v", got, err)
	}
	// The schema is read in the dialect of the query.
	got, err = CheckSchema("SELECT `a b` FROM `t`", "CREATE TABLE `t` (`a b` INT UNSIGNED AUTO_INCREMENT) ENGINE=InnoDB", "mysql")
	if err != nil || !got.Valid {
		t.Errorf("MySQL: %+v, %v", got, err)
	}
}

func TestLineage(t *testing.T) {
	got, err := Lineage("SELECT u.name AS who, o.total, 1 AS one FROM users u JOIN orders o ON o.user_id = u.id", ddl, "")
	if err != nil {
		t.Fatal(err)
	}
	want := &LineageReport{Complete: true, Issues: []Issue{}, Outputs: []LineageOutput{
		{Ordinal: 1, Name: "who", Resolved: true, Inputs: []Column{{Schema: "default", Table: "users", Column: "name"}}},
		{Ordinal: 2, Name: "total", Resolved: true, Inputs: []Column{{Schema: "default", Table: "orders", Column: "total"}}},
		{Ordinal: 3, Name: "one", Resolved: true, Inputs: []Column{}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Lineage =\n%+v\nwant\n%+v", got, want)
	}
	for _, sql := range []string{
		"WITH u AS (SELECT name AS n FROM users) SELECT n FROM u",
		"SELECT n FROM (SELECT name FROM users) AS d(n)",
		"SELECT upper(name) FROM users WHERE id > 1",
	} {
		got, err := Lineage(sql, ddl, "")
		if err != nil || !got.Complete || len(got.Outputs) != 1 ||
			!reflect.DeepEqual(got.Outputs[0].Inputs, []Column{{Schema: "default", Table: "users", Column: "name"}}) {
			t.Errorf("%s: %+v, %v", sql, got, err)
		}
	}
	if got, err := Lineage("SELECT * FROM users", ddl, ""); err != nil || len(got.Outputs) != 2 || got.Outputs[1].Name != "name" {
		t.Errorf("wildcard: %+v, %v", got, err)
	}
	if got, err := Lineage("DELETE FROM users", ddl, ""); err != nil || got.Complete || len(got.Issues) == 0 {
		t.Errorf("DELETE: %+v, %v", got, err)
	}
}

func TestErrors(t *testing.T) {
	_, err := CheckSchema("SELECT 1", ddl, "nope")
	if _, ok := errors.AsType[*DialectError](err); !ok {
		t.Errorf("unknown dialect: %v", err)
	}
	for _, bad := range []string{"CREATE TABLE (", "", "SELECT 1"} {
		_, err = Lineage("SELECT id FROM users", bad, "")
		if _, ok := errors.AsType[*DDLError](err); !ok {
			t.Errorf("schema %q: %v", bad, err)
		}
	}
	if _, err = Optimize("SELEC 1", ""); err == nil {
		t.Error("invalid SQL was accepted")
	}
}
