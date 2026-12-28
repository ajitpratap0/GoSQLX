// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func TestBoundRowsAndOrder(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL(`
		CREATE TABLE app.users (id INT NOT NULL, alias_name TEXT, first_name TEXT NOT NULL, last_name TEXT NOT NULL);
		CREATE TABLE audit.events (uid INT NOT NULL, note TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	cat.DefaultSchema = "app"
	const prefix = `package p
import "database/sql"
func f(db *sql.DB, ctx any) {
 var firstName, lastName, x, y string
 var u struct { FirstName, LastName string }
 var id int
`
	const row = `db.QueryRow("SELECT alias_name FROM users")`
	const pair = `db.QueryRow("SELECT first_name, last_name FROM users")`
	for _, tc := range []struct {
		name, body, code string
	}{
		{"short", "row := " + row + "\nrow.Scan(&x)", "nullable"},
		{"context", `var row = db.QueryRowContext(ctx, "SELECT alias_name FROM users"); row.Scan(&x)`, "nullable"},
		{"long rows", `var rows, err = db.Query("SELECT alias_name FROM users"); rows.Scan(&x)`, "nullable"},
		{"parentheses", "row := (" + row + "); (row).Scan(&x)", "nullable"},
		{"const chain", `const (q1 = "SELECT alias_name FROM users"; q2); db.QueryRow(string(q2)).Scan(&x)`, "nullable"},
		{"const conversion", `const q = "SELECT alias_name"+string(32)+"FROM users"; db.QueryRow(q).Scan(&x)`, "nullable"},
		{"changed", "row := " + row + "; row = " + pair + "; row.Scan(&x)", "incomplete"},
		{"shadow", "row := " + row + "; { row := 2; row.Scan(&x) }", ""},
		{"fields", pair + ".Scan(&u.LastName,&u.FirstName)", "order"},
		{"locals", "row := " + pair + "; row.Scan(&lastName,&firstName)", "order"},
		{"alias", `db.QueryRow("SELECT first_name AS y, last_name AS x FROM users").Scan(&x,&y)`, "order"},
		{"right order", pair + ".Scan(&firstName,&lastName)", ""},
		{"partial match", pair + ".Scan(&lastName,&x)", ""},
		{"duplicate destination", pair + ".Scan(&lastName,&lastName)", ""},
		{"duplicate projection", `db.QueryRow("SELECT first_name,first_name AS firstname FROM users").Scan(&firstName,&lastName)`, ""},
		{"different Go types", `{ var lastName sql.NullString; ` + pair + ".Scan(&lastName, &firstName) }", ""},
		{"different types", `db.QueryRow("SELECT id, first_name FROM users").Scan(&firstName,&id)`, ""},
		{"missing default source", `db.QueryRow("SELECT note FROM events").Scan(&x)`, "incomplete"},
		{"missing default join", `db.QueryRow("SELECT u.id FROM users u JOIN events e ON e.uid=u.id").Scan(&id)`, "incomplete"},
		{"qualified left join", `db.QueryRow("SELECT note FROM users u LEFT JOIN audit.events e ON e.uid=u.id").Scan(&x)`, "nullable"},
		{"qualified join", `db.QueryRow("SELECT u.id FROM users u JOIN audit.events e ON e.uid=u.id").Scan(&id)`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Check("rows.go", []byte(prefix+tc.body+"\n}"), cat)
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" && len(got) == 0 {
				return
			}
			if len(got) != 1 || got[0].Code != tc.code || got[0].QueryLine != 7 ||
				got[0].Line != 7+strings.Count(tc.body, "\n") || got[0].Message == "" {
				t.Fatalf("want %q, got %+v", tc.code, got)
			}
		})
	}
}

func TestScanBounds(t *testing.T) {
	if _, err := Check("huge.go", []byte("package p\n"+strings.Repeat(" ", 1<<20)), nil); err == nil {
		t.Fatal("accepted oversized Go input")
	}
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE t (id INT NOT NULL)")
	if err != nil {
		t.Fatal(err)
	}
	src := `package p
import "database/sql"
func f(db *sql.DB) {
 const padding = "` + strings.Repeat(" ", 1<<15) + `"
 const q = "SELECT id FROM t"+padding+padding
 var id int
 db.QueryRow(q).Scan(&id)
}`
	got, err := Check("limit.go", []byte(src), cat)
	if err != nil || len(got) != 1 || got[0].Code != "incomplete" {
		t.Fatalf("oversized SQL: %+v, %v", got, err)
	}
}

func TestOrderWithNullableColumns(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE t (first_name TEXT, last_name TEXT)")
	if err != nil {
		t.Fatal(err)
	}
	src := `package p
import "database/sql"
func f(db *sql.DB) {
 var firstName, lastName string
 db.QueryRow("SELECT first_name,last_name FROM t").Scan(&lastName,&firstName)
}`
	got, err := Check("mixed.go", []byte(src), cat)
	if err != nil || len(got) != 3 || got[0].Code != "nullable" || got[1].Code != "nullable" ||
		got[2].Code != "order" || got[2].Ordinal != 1 || !strings.Contains(got[2].Message, "output 2") {
		t.Fatalf("want both NULL risks and order advisory: %+v, %v", got, err)
	}
}

func TestRepeatedAndDistinctQueryBudget(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE t (id INT NOT NULL)")
	if err != nil {
		t.Fatal(err)
	}
	var src strings.Builder
	src.WriteString(`package p
import "database/sql"
func f(db *sql.DB) {
 var id int
 const padding = "` + strings.Repeat(" ", 63<<10) + `"
`)
	for _, alias := range "aabcdefghijklmnopqa" {
		src.WriteString(`db.QueryRow("SELECT id FROM t AS ` + string(alias) + `"+padding).Scan(&id)` + "\n")
	}
	src.WriteString("}")
	got, err := Check("budget.go", []byte(src.String()), cat)
	if err != nil || len(got) != 1 || got[0].Code != "incomplete" || got[0].Line != 23 {
		t.Fatalf("only the 17th distinct SQL should exceed the budget: %+v, %v", got, err)
	}
}
