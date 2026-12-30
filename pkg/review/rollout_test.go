// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/review/workload"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func snapshot(t *testing.T, ddl string) *schema.Catalog {
	t.Helper()
	c, e := LoadSnapshot(ddl, "")
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestRollout(t *testing.T) {
	old := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY, total INT NOT NULL)")
	head := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY, amount INT NOT NULL)")
	overlap := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY, total INT NOT NULL, amount INT NOT NULL)")
	oldq := "SELECT total FROM orders"
	nextq := "SELECT amount FROM orders"
	r, e := Compare(Input{Base: old, Head: head, Overlap: overlap, Old: map[string]string{"get.sql": oldq}, New: map[string]string{"get.sql": nextq}})
	if e != nil || len(r.Queries) != 2 {
		t.Fatalf("%+v %v", r, e)
	}
	a, b := r.Queries[0], r.Queries[1]
	if a.Base.State != "ok" || a.Head.State != "broken" || a.Overlap.State != "ok" || a.Change != "new_break" || b.Base.State != "broken" || b.Head.State != "ok" || b.Overlap.State != "ok" || b.Change != "requires_schema" {
		t.Fatalf("%+v", r)
	}
}
func TestMixedScriptAndUnchanged(t *testing.T) {
	b := snapshot(t, "CREATE TABLE t(id INT, k INT); CREATE TABLE u(id INT)")
	h := snapshot(t, "CREATE TABLE t(id INT); CREATE TABLE u(id INT)")
	src := map[string]string{"a.sql": "SELECT t.id FROM t JOIN u ON u.id=t.k; SELECT id FROM t WHERE k>0; SELECT * FROM t; DELETE FROM t; SELECT z FROM t; SELECT 1"}
	r, e := Compare(Input{Base: b, Head: h, Old: src, New: src})
	if e != nil || len(r.Queries) != 6 || r.Breaks != 2 || r.Incomplete != 2 {
		t.Fatalf("%+v %v", r, e)
	}
	for i, c := range []string{"new_break", "new_break", "incomplete", "incomplete", "pre_existing", "unchanged"} {
		if r.Queries[i].Change != c {
			t.Errorf("%d: %+v", i, r.Queries[i])
		}
	}
}
func TestScopeAndSnapshots(t *testing.T) {
	for _, ddl := range []string{"", "SELECT 1", "CREATE TABLE t(id INT); DROP TABLE t", "CREATE TABLE t(id INT,id INT)", "CREATE TABLE t(id INT); CREATE TABLE t(x INT)", "CREATE TABLE app.orders(id INT); CREATE TABLE audit.orders(id INT)"} {
		if _, e := LoadSnapshot(ddl, ""); e == nil {
			t.Errorf("accepted %q", ddl)
		}
	}
	b, e := LoadSnapshot("CREATE TABLE app.orders(id INT); CREATE TABLE audit.orders(id INT)", "app")
	if e != nil {
		t.Fatal(e)
	}
	h, e := LoadSnapshot("CREATE TABLE app.other(id INT); CREATE TABLE audit.orders(id INT)", "app")
	if e != nil {
		t.Fatal(e)
	}
	r, e := Compare(Input{Base: b, Head: h, Old: map[string]string{"a": "SELECT id FROM orders", "b": "SELECT id FROM audit.orders"}})
	if e != nil || r.Breaks != 1 || r.Queries[1].Change != "unchanged" {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestRebindingAndRanking(t *testing.T) {
	b := snapshot(t, "CREATE TABLE a.t(id INT)")
	h := snapshot(t, "CREATE TABLE b.t(id INT)")
	m, e := workload.New("postgresql", false)
	if e != nil {
		t.Fatal(e)
	}
	q := "SELECT id FROM t"
	if e = m.Add(q, 9); e != nil {
		t.Fatal(e)
	}
	r, e := Compare(Input{Base: b, Head: h, Old: map[string]string{"a": "SELECT 1", "b": q}, Workload: m})
	if e != nil || r.Queries[0].Change != "changed_binding" || r.Queries[0].Usage.Count != 9 {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestOverlapWrite(t *testing.T) {
	b := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY,total INT NOT NULL)")
	overlap := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY,total INT NOT NULL,amount INT NOT NULL)")
	r, e := Compare(Input{Base: b, Head: overlap, Old: map[string]string{"foo": "SELECT total FROM orders; INSERT INTO orders(id,total) VALUES(1,100)"}})
	if e != nil || len(r.Queries) != 2 || r.Queries[0].Head.State != "ok" || r.Queries[1].Change != "new_break" || r.Queries[1].Kind != "insert" {
		t.Fatalf("%+v %v", r, e)
	}
}

func TestPairedChanges(t *testing.T) {
	cat := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY, status TEXT); CREATE TABLE receipts(order_id INT,code TEXT)")
	old := "SELECT bad FROM orders; SELECT id FROM orders WHERE status='paid'; SELECT o.id,r.code FROM orders o INNER JOIN receipts r ON r.order_id=o.id"
	next := "SELECT bad FROM orders; SELECT id FROM orders WHERE status='void'; SELECT o.id,r.code FROM orders o LEFT JOIN receipts r ON r.order_id=o.id"
	r, e := Compare(Input{Base: cat, Head: cat, Old: map[string]string{"a": old}, New: map[string]string{"a": next}})
	if e != nil || len(r.Queries) != 5 || r.Breaks != 0 || r.Queries[0].Change != "pre_existing" {
		t.Fatalf("%+v %v", r, e)
	}
	for i, want := range map[int]string{2: "where", 4: "join_type"} {
		q := r.Queries[i]
		if q.Revision != "new" || len(q.Edits) != 1 || q.Edits[0] != want {
			t.Fatalf("%+v", q)
		}
	}
}

func TestChangedShape(t *testing.T) {
	b := snapshot(t, "CREATE TABLE orders(id INT NOT NULL)")
	h := snapshot(t, "CREATE TABLE orders(id TEXT)")
	r, e := Compare(Input{Base: b, Head: h, Old: map[string]string{"q": "SELECT id AS order_id FROM orders"}})
	if e != nil || len(r.Queries) != 1 || r.Queries[0].Change != "changed_column" {
		t.Fatalf("%+v %v", r, e)
	}
}

func TestUnsupportedAndRequiredWrites(t *testing.T) {
	cat := snapshot(t, "CREATE TABLE t(id INT PRIMARY KEY, a TEXT NOT NULL DEFAULT 'a')")
	for q, want := range map[string]string{"INSERT INTO t(id) VALUES (1)": "ok", "INSERT INTO t(id,a) VALUES(1,NULL)": "broken", "INSERT INTO t(id) VALUES(?)": "incomplete", "SELECT \"ID\" FROM t": "incomplete", "SELECT x FROM t": "broken", "SELECT * FROM t": "incomplete", "SELECT t.id FROM t JOIN t AS t2 ON t2.id=t.id": "ok"} {
		r, e := Compare(Input{Base: cat, Head: cat, Old: map[string]string{"q": q}})
		if e != nil || len(r.Queries) != 1 || r.Queries[0].Base.State != want {
			t.Errorf("%s: %+v %v", q, r, e)
		}
	}
}

func TestSnapshotDefaultsAndCase(t *testing.T) {
	for _, tc := range []struct{ defaultSQL, want string }{{"''", "ok"}, {"NULL", "broken"}, {"0", "ok"}} {
		cat := snapshot(t, "CREATE TABLE t(id INT, code TEXT NOT NULL DEFAULT "+tc.defaultSQL+")")
		r, err := Compare(Input{Base: cat, Head: cat, Old: map[string]string{"a": "INSERT INTO t(id) VALUES(1)"}})
		if err != nil || r.Queries[0].Base.State != tc.want {
			t.Errorf("%s: %+v %v", tc.defaultSQL, r, err)
		}
	}
	b := snapshot(t, "CREATE TABLE t(id INT)")
	h := snapshot(t, "CREATE TABLE T(ID int)")
	r, err := Compare(Input{Base: b, Head: h, Old: map[string]string{"a": "SELECT id FROM t"}})
	if err != nil || r.Queries[0].Change != "unchanged" {
		t.Errorf("case only: %+v %v", r, err)
	}
}
func TestContextChanges(t *testing.T) {
	cat := snapshot(t, "CREATE TABLE t(id INT)")
	for _, script := range []string{"DROP TABLE t; SELECT id FROM t", "SET search_path TO audit; SELECT id FROM t", "ALTER TABLE t DROP COLUMN id; SELECT id FROM t"} {
		r, err := Compare(Input{Base: cat, Head: cat, Old: map[string]string{"a": script}})
		if err != nil || len(r.Queries) != 2 || r.Queries[1].Change != "incomplete" {
			t.Errorf("script %s: %+v %v", script, r, err)
		}
	}
}

func TestCloudReviewControls(t *testing.T) {
	for _, ddl := range []string{"CREATE TABLE t(id INT PRIMARY KEY,k INT PRIMARY KEY)", "CREATE TABLE t(id INT,UNIQUE(id,id))"} {
		if _, err := LoadSnapshot(ddl, ""); err == nil {
			t.Errorf("accepted invalid snapshot %s", ddl)
		}
	}
	b := snapshot(t, "CREATE TABLE a(id INT,k INT);CREATE TABLE b(id INT)")
	h := snapshot(t, "CREATE TABLE a(id INT,k INT);CREATE TABLE b(id INT,k INT)")
	q := "SELECT k FROM a JOIN b ON a.id=b.id"
	r, err := Compare(Input{Base: b, Head: h, Old: map[string]string{"a": q}})
	if err != nil || r.Breaks != 1 || r.Queries[0].Head.State != "broken" {
		t.Errorf("ambiguity: %+v %v", r, err)
	}
	r, err = Compare(Input{Base: b, Head: b, Old: map[string]string{"a": "SELECT missing FROM a"}, New: map[string]string{"a": "SELECT missing FROM a; SELECT 1"}})
	if err != nil || r.Breaks != 0 || len(r.Queries) != 2 || r.Queries[0].Change != "pre_existing" {
		t.Errorf("appended: %+v %v", r, err)
	}
	s := snapshot(t, "CREATE TABLE t(id SERIAL, k INT)")
	r, err = Compare(Input{Base: s, Head: s, Old: map[string]string{"a": "INSERT INTO t(id,k) VALUES(NULL,1)"}})
	if err != nil || r.Queries[0].Head.State == "ok" {
		t.Errorf("serial: %+v %v", r, err)
	}
}

func TestReviewWrappedColumnAndSpecialName(t *testing.T) {
	b := snapshot(t, "CREATE TABLE t(total INT NOT NULL)")
	h := snapshot(t, "CREATE TABLE t(total INT)")
	for _, q := range []string{"SELECT (total) FROM t", "SELECT ((total)) AS gross FROM t"} {
		r, err := Compare(Input{Base: b, Head: h, Old: map[string]string{"q": q}})
		if err != nil || len(r.Queries) != 1 || r.Queries[0].Change != "changed_column" {
			t.Errorf("wrapped %s: %+v %v", q, r, err)
		}
	}
	r, err := Compare(Input{Base: b, Head: h, Old: map[string]string{"q": "SELECT CURRENT_USER FROM t"}})
	if err != nil || len(r.Queries) != 1 || r.Queries[0].Head.State != "incomplete" {
		t.Errorf("special value: %+v %v", r, err)
	}
}

func TestUnsupportedGroupingCannotProveBreak(t *testing.T) {
	cat := snapshot(t, "CREATE TABLE orders(id INT PRIMARY KEY,code TEXT,total INT)")
	for _, q := range []string{"SELECT code AS sku, SUM(total) FROM orders GROUP BY sku", "SELECT id,code,SUM(total) FROM orders GROUP BY id", "SELECT id FROM orders WHERE code=CURRENT_ROLE"} {
		r, err := Compare(Input{Base: cat, Head: cat, New: map[string]string{"q": q}})
		if err != nil || r.Breaks != 0 || r.Incomplete != 1 {
			t.Errorf("%s: %+v %v", q, r, err)
		}
	}
}
