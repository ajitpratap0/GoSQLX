// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The expected columns were compared with DuckDB 2.0.1. An empty string means
// a report without outputs.
func TestTraceColumnLineageDuckDB(t *testing.T) {
	cat := columnLineageCatalog(t)
	for _, tc := range []struct{ sql, want string }{
		{"FROM archived", "id=archived.id, name=archived.name"},
		{"FROM archived SELECT name", "name=archived.name"},
		{"SELECT * FROM (FROM archived) t(a)", "a=archived.id, name=archived.name"},
		{"FROM archived UNION ALL SELECT org_id, name FROM orgs", "id=archived.id+orgs.org_id, name=archived.name+orgs.name"},
		{"TABLE archived", "id=archived.id, name=archived.name"},

		{"SELECT id, name FROM users UNION BY NAME SELECT name, id FROM archived", "id=users.id+archived.id, name=users.name+archived.name"},
		{"SELECT id, name FROM users UNION ALL BY NAME SELECT id FROM orders", ""},

		{"SELECT * EXCLUDE (id) FROM archived", "name=archived.name"},
		{"SELECT * EXCLUDE (id) REPLACE (upper(name) AS name) FROM archived", "name=archived.name"},
		{"SELECT * REPLACE (upper(name) AS id) FROM archived", "id=archived.name, name=archived.name"},
		{"SELECT * RENAME (id AS k) FROM archived", "k=archived.id, name=archived.name"},
		{"SELECT * REPLACE (1 AS name) FROM orgs g JOIN archived a ON g.org_id = a.id", ""},
		{"SELECT * RENAME (name AS k) FROM orgs g JOIN archived a ON g.org_id = a.id", ""},
		{"SELECT * LIKE 'n%' FROM archived", "=?"},
		{"SELECT * EXCLUDE (id) LIKE 'n%' FROM archived", "=?"},
		{"SELECT COLUMNS('i.*') FROM users", ""},
		{"SELECT max(COLUMNS(*)) FROM users", "=?"},
		{"SELECT struct_pack(*COLUMNS(*)) AS c FROM archived", "c=?"},

		{"SELECT list_transform([id], lambda x: x + org_id) AS a FROM users", "a=users.id+users.org_id"},
		{"SELECT list_transform([1], lambda org_id: org_id + id) AS a FROM users", "a=users.id"},
		{"SELECT [id FOR id IN [1, 2]] AS a FROM users", "a=?"},

		{"SELECT {id: org_id} AS s FROM users", "s=users.org_id"},
		{"SELECT {nosuch: id, \"name\": {email: org_id}} AS s FROM users", "s=users.id+users.org_id"},
		{"SELECT s.id FROM (SELECT {id: org_id} AS s FROM users)", "id=users.org_id"},
		{"SELECT MAP {id: org_id} AS m FROM users", "m=users.id+users.org_id"},

		{"SELECT x: id, y: x + org_id FROM users", "x=users.id, y=users.id+users.org_id"},
		{"SELECT a.id FROM a: archived", "id=archived.id"},
		{"SELECT id + 1 AS org_id, org_id + 1 AS m FROM users", "org_id=users.id, m=?"},
		{"SELECT #1 FROM users", "=?"},

		{"SELECT * FROM archived a POSITIONAL JOIN orgs g", "id=archived.id, name=archived.name, org_id=orgs.org_id, name=orgs.name, parent=orgs.parent"},
		{"SELECT id FROM orders o ASOF LEFT JOIN archived a USING (id)", "id=orders.id"},
		{"SELECT * FROM archived a SEMI JOIN orders o USING (id)", ""},
		{"SELECT * FROM archived NATURAL JOIN orgs", ""},

		{"SELECT unnest([id, org_id]) AS x FROM users", "x=users.id+users.org_id"},
		{"SELECT unnest(tags) AS x FROM users", "x=users.tags"},
		{"SELECT unnest([{'a': id}]) AS x FROM users", "x=users.id"},
		{"SELECT unnest({'a': id, 'b': name}) FROM users", ""},
		{"SELECT unnest(s) FROM (SELECT struct_pack(a := id) AS s FROM users)", ""},
		{"SELECT unnest(d.s) FROM (SELECT {'a': id} AS s FROM users) d", ""},
		{"SELECT unnest(id::STRUCT(a INT)) FROM users", ""},
		{"SELECT unnest(a) FROM archived a", ""},
		{"SELECT unnest([{'a': id}], recursive := true) FROM users", ""},

		{"FROM (PIVOT orders ON status USING sum(total))", ""},
		{"SELECT * FROM 'f.parquet'", ""},
		{"SELECT id FROM read_csv('a.csv')", "id=?"},
		{"WITH RECURSIVE t(a, b) USING KEY (a) AS (SELECT id, name FROM archived UNION SELECT t.a, g.name FROM t JOIN orgs g ON g.org_id = t.a) FROM t",
			"a=archived.id, b=archived.name+orgs.name"},
	} {
		r := traceColumns(t, cat, keywords.DialectDuckDB, tc.sql)
		if got := describe(r); got != tc.want {
			t.Errorf("%s\n got %s\nwant %s\n%v", tc.sql, got, tc.want, r.Diagnostics)
		}
	}
}

// A file is not a table, so no diagnostic quotes its name like one.
func TestTraceColumnLineageDuckDBFileNameIsNotQuoted(t *testing.T) {
	tree, err := gosqlx.ParseWithDialect("SELECT a FROM 'https://host.invalid/data.parquet'", keywords.DialectDuckDB)
	if err != nil {
		t.Fatal(err)
	}
	report := schema.TraceColumnLineage(tree, columnLineageCatalog(t))
	if report.Complete || len(report.Diagnostics) == 0 {
		t.Fatalf("a file has no known columns, got %+v", report)
	}
	for _, d := range report.Diagnostics {
		if strings.Contains(d.Message, "host.invalid") {
			t.Errorf("diagnostic quotes the file name: %s", d.Message)
		}
	}
}
