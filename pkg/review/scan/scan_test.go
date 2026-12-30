// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func TestCheck(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL(`
 CREATE TABLE users (id INT NOT NULL, nick TEXT, active BOOLEAN NOT NULL);
 CREATE TABLE roles (uid INT NOT NULL, code TEXT NOT NULL);
 CREATE TABLE events (ts TIMESTAMP, total NUMERIC(12,2), n INTEGER);`)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = `package p
import s "database/sql"
type custom string
type other struct{}; func (*custom) Scan(any) error { return nil }
func f(db *s.DB, fake other, q string) {
 var id int
 var name string
 var maybe *string
 var safe s.NullString
 var dst custom
`
	const join = "SELECT u.id, r.code AS label FROM users u LEFT JOIN roles r ON r.uid=u.id"
	const rows = "rows, err := db.Query(\"SELECT nick FROM users\")\n"
	const call = "db.QueryRow(\"SELECT nick FROM users\")"
	for _, tc := range []struct {
		name, body, code string
		ordinal, line    int
	}{
		{"direct", call + ".\nScan(&name)", "nullable", 1, 12},
		{"join", "db.QueryRowContext(ctx, `" + join + "`).Scan(&id,&name)", "nullable", 2, 11},
		{"guard", "db.QueryRow(`" + join + " WHERE r.code IS NOT NULL`).Scan(&id,&name)", "", 0, 0},
		{"parenthesized guard", `db.QueryRow("SELECT nick FROM users WHERE (nick) IS NOT NULL").Scan(&name)`, "", 0, 0},
		{"parenthesized join guard", "db.QueryRow(`" + join + " WHERE ((r.code)) IS NOT NULL`).Scan(&id,&name)", "", 0, 0},
		{"parenthesized projection", `db.QueryRow("SELECT ((nick)) AS label FROM users").Scan(&name)`, "nullable", 1, 11},
		{"parenthesized projection guarded", `db.QueryRow("SELECT (nick) FROM users WHERE ((nick) IS NOT NULL)").Scan(&name)`, "", 0, 0},
		{"other guard", `db.QueryRow("SELECT (nick) FROM users WHERE (id) IS NOT NULL").Scan(&name)`, "nullable", 1, 11},
		{"parenthesized expression", `db.QueryRow("SELECT (id+1) FROM users").Scan(&id)`, "incomplete", 0, 11},
		{"quoted source", `db.QueryRow("SELECT nick FROM \"Users\"").Scan(&name)`, "incomplete", 0, 11},
		{"quoted column", `db.QueryRow("SELECT \"Nick\" FROM users").Scan(&name)`, "incomplete", 0, 11},
		{"quoted guard", `db.QueryRow("SELECT nick FROM users WHERE \"Nick\" IS NOT NULL").Scan(&name)`, "incomplete", 0, 11},
		{"quoted alias", `db.QueryRow("SELECT u.nick FROM users AS \"U\"").Scan(&name)`, "incomplete", 0, 11},
		{"plain casing", `db.QueryRow("SELECT NICK FROM Users").Scan(&name)`, "nullable", 1, 11},
		{"or", "db.QueryRow(`" + join + " WHERE r.code IS NOT NULL OR u.id=2`).Scan(&id,&name)", "nullable", 2, 11},
		{"pointer", call + ".Scan(&maybe)", "", 0, 0},
		{"null string", call + ".Scan(&safe)", "", 0, 0},
		{"count", call + ".Scan(&id,&name)", "arity", 0, 11},
		{"type", `db.QueryRow("SELECT active FROM users").Scan(&id)`, "type", 1, 11},
		{"time from int", `var tm s.NullTime; db.QueryRow("SELECT id FROM users").Scan(&tm)`, "type", 1, 11},
		{"time from nullable integer", `var tm s.NullTime; db.QueryRow("SELECT n FROM events").Scan(&tm)`, "type", 1, 11},
		{"time from decimal", `var tm s.NullTime; db.QueryRow("SELECT total FROM events").Scan(&tm)`, "type", 1, 11},
		{"time from timestamp", `var tm s.NullTime; db.QueryRow("SELECT ts FROM events").Scan(&tm)`, "", 0, 0},
		{"string from number", `db.QueryRow("SELECT n FROM events").Scan(&safe)`, "", 0, 0},
		{"const", "const sql = \"SELECT nick \" + \"FROM users\"; db.QueryRow(sql).Scan(&name)", "nullable", 1, 11},
		{"loop", rows + "for rows.Next() {\n rows.Scan(&name) }", "nullable", 1, 13},
		{"shadow", rows + "{ rows := fake; rows.Scan(&name) }", "", 0, 0},
		{"closure", rows + "func(){ rows.Scan(&name) }()", "", 0, 0},
		{"changed", rows + "rows,err = db.Query(q); rows.Scan(&name)", "incomplete", 0, 12},
		{"unrelated", `fake.QueryRow("SELECT nick FROM users").Scan(&name)`, "", 0, 0},
		{"dynamic", "db.QueryRow(q).Scan(&name)", "incomplete", 0, 11},
		{"scanner", call + ".Scan(&dst)", "incomplete", 1, 11},
		{"spread", call + ".Scan(args...)", "incomplete", 0, 11},
		{"cte", `db.QueryRow("WITH c AS (SELECT nick FROM users) SELECT nick FROM c").Scan(&name)`, "incomplete", 0, 11},
		{"star", `db.QueryRow("SELECT * FROM users").Scan(&name)`, "incomplete", 0, 11},
		{"missing", `db.QueryRow("SELECT nick FROM users WHERE missing=1").Scan(&name)`, "incomplete", 0, 11},
		{"open", `conn, _ := s.Open("driver", q); conn.QueryRow("SELECT nick FROM users").Scan(&name)`, "nullable", 1, 11},
		{"tuple", `db.QueryRow("SELECT id,nick FROM users").Scan(destinations())`, "incomplete", 0, 11},
		{"address", rows + "replace(&rows); rows.Scan(&name)", "incomplete", 0, 12},
		{"query context", `r,_:=db.QueryContext(ctx,"SELECT nick FROM users"); r.Scan(&name)`, "nullable", 1, 11},
		{"bad SQL", `db.QueryRow("SELECT (").Scan(&name)`, "incomplete", 0, 11},
		{"expression", `db.QueryRow("SELECT id+1 FROM users").Scan(&id)`, "incomplete", 0, 11},
		{"unqualified", `db.QueryRow("SELECT code FROM users u LEFT JOIN roles r ON r.uid=u.id").Scan(&name)`, "nullable", 1, 11},
		{"self", `db.QueryRow("SELECT r.id FROM users u LEFT JOIN users r ON r.id=u.id WHERE u.id IS NOT NULL").Scan(&id)`, "nullable", 1, 11},
		{"inner", `db.QueryRow("SELECT r.id FROM users u JOIN users r ON r.id=u.id").Scan(&id)`, "", 0, 0},
		{"and", `db.QueryRow("SELECT nick FROM users WHERE id=3 AND (nick IS NOT NULL)").Scan(&name)`, "", 0, 0},
		{"right", `db.QueryRow("SELECT u.id FROM users u RIGHT JOIN users r ON r.id=u.id").Scan(&id)`, "incomplete", 0, 11},
		{"not pointer", call + ".Scan(name)", "incomplete", 1, 11},
		{"missing arg", "db.QueryRow().Scan(&name)", "incomplete", 0, 11},
		{"multi", `db.QueryRow("SELECT nick FROM users; SELECT id FROM users").Scan(&name)`, "incomplete", 0, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Check("input.go", []byte(prefix+tc.body+"\n}"), cat)
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" && len(got) == 0 {
				return
			}
			if len(got) != 1 || got[0].Code != tc.code || got[0].Ordinal != tc.ordinal || got[0].Line != tc.line || got[0].QueryLine != 11 || got[0].Message == "" {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
	}
	if _, err := Check("bad.go", []byte("package"), cat); err == nil {
		t.Fatal("missing syntax error")
	}
}

func TestMultipleFindings(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE users (nick TEXT, active BOOLEAN NOT NULL)")
	if err != nil {
		t.Fatal(err)
	}
	src := []byte(`package p
import "database/sql"
import "context"
func read(ctx context.Context, c *sql.Conn, tx *sql.Tx) error {
 var name string
 var n sql.NullInt64
 if err := c.QueryRowContext(ctx, "SELECT nick, active FROM users").
 Scan(&name, &n); err != nil { return err }
 return tx.QueryRow("SELECT nick FROM users").Scan(&name)
}`)
	got, err := Check("read.go", src, cat)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Code != "nullable" || got[0].Ordinal != 1 ||
		got[1].Code != "type" || got[1].Ordinal != 2 || got[1].Line != 8 || got[1].QueryLine != 7 ||
		got[2].Code != "nullable" || got[2].QueryLine != 9 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	got, err = Check("read.go", src, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Code != "incomplete" || got[1].Code != "incomplete" {
		t.Fatalf("missing catalog: %+v", got)
	}
}
