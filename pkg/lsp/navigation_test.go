// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package lsp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestNavigation(t *testing.T) {
	for _, tc := range []struct {
		d                  keywords.SQLDialect
		sql, newName, want string
		defs, refs         int
	}{
		{"postgresql", "WITH t AS (SELECT 1) INSERT INTO t SELECT * FROM |t", "z", "WITH z AS (SELECT 1) INSERT INTO t SELECT * FROM z", 1, 1},
		{"postgresql", "WITH t AS (SELECT 1) UPDATE |t SET id=2", "z", "WITH t AS (SELECT 1) UPDATE z SET id=2", 0, 1},
		{"postgresql", "WITH t AS (SELECT 1) DELETE FROM |t", "z", "WITH t AS (SELECT 1) DELETE FROM z", 0, 1},
		{"postgresql", "INSERT INTO |t VALUES (1) ON CONFLICT(id) DO UPDATE SET n=t.n+1", "z", "INSERT INTO z VALUES (1) ON CONFLICT(id) DO UPDATE SET n=z.n+1", 0, 2},
		{"postgresql", "INSERT INTO t AS |u VALUES (1) RETURNING u.id", "z", "INSERT INTO t AS z VALUES (1) RETURNING z.id", 1, 1},
		{"postgresql", "SELECT u.f(x), |u.id FROM users u", "z", "SELECT u.f(x), z.id FROM users z", 1, 1},
		{"postgresql", "SELECT |u.id, (SELECT u.id FROM (a u JOIN b ON u.id=b.id) j) FROM users u", "z", "SELECT z.id, (SELECT z.id FROM (a u JOIN b ON u.id=b.id) j) FROM users z", 1, 2},
		{"sqlserver", "SELECT * FROM |t; SELECT * FROM t FOR SYSTEM_TIME ALL AS a, t AS b", "z", "SELECT * FROM z; SELECT * FROM z FOR SYSTEM_TIME ALL AS a, z AS b", 0, 3},
		{"clickhouse", "WITH 7 AS days SELECT count() FROM |web_events", "hits", "WITH 7 AS days SELECT count() FROM hits", 0, 1},
		{"clickhouse", "WITH (SELECT max(ts) FROM web_events) AS latest SELECT count() FROM |web_events", "hits", "WITH (SELECT max(ts) FROM hits) AS latest SELECT count() FROM hits", 0, 2},
		{"snowflake", "SELECT |t.$1 FROM @my_stage/users/ (FILE_FORMAT => 'my_csv') t", "z", "SELECT z.$1 FROM @my_stage/users/ (FILE_FORMAT => 'my_csv') z", 1, 1},
		{"sqlserver", "SET @name = (SELECT TOP (1) Name FROM dbo.|Customers ORDER BY Id)", "clients", "SET @name = (SELECT TOP (1) Name FROM dbo.clients ORDER BY Id)", 0, 1},
		{"sqlserver", "IF EXISTS (SELECT 1 FROM sys.|tables WHERE name = N'Customers') DROP TABLE dbo.Customers", "objects", "IF EXISTS (SELECT 1 FROM sys.objects WHERE name = N'Customers') DROP TABLE dbo.Customers", 0, 1},
		{"oracle", "SELECT |a.id FROM users a", "usr", "SELECT usr.id FROM users usr", 1, 1},
		{"mariadb", "SELECT |a.id FROM users a", "usr", "SELECT usr.id FROM users usr", 1, 1},
		{"redshift", "SELECT |a.id FROM users a", "usr", "SELECT usr.id FROM users usr", 1, 1},
		{"snowflake", "SELECT |a.id FROM users a", "usr", "SELECT usr.id FROM users usr", 1, 1},
		{"clickhouse", "SELECT |a.id FROM users a", "usr", "SELECT usr.id FROM users usr", 1, 1},
		{"generic", "SELECT a.|t.id, b.t.id FROM a.t, b.t", "items", "SELECT a.items.id, b.t.id FROM a.items, b.t", 0, 2},
		{"generic", "SELECT 'visited t today' FROM |t", "items", "SELECT 'visited t today' FROM items", 0, 1},
		{"generic", "SELECT |u.id FROM users u WHERE EXISTS (SELECT 1 FROM inner_t i WHERE i.id=u.id)", "p", "SELECT p.id FROM users p WHERE EXISTS (SELECT 1 FROM inner_t i WHERE i.id=p.id)", 1, 2},
		{"generic", "SELECT * FROM a |u UNION SELECT * FROM b u", "p", "SELECT * FROM a p UNION SELECT * FROM b u", 1, 0},
		{"generic", "CREATE TABLE t(x INT); SELECT |t.x FROM t", "items", "CREATE TABLE items(x INT); SELECT items.x FROM items", 1, 2},
		{"generic", "CREATE VIEW v AS SELECT 1; CREATE VIEW v AS SELECT 2; SELECT * FROM |v", "w", "CREATE VIEW w AS SELECT 1; CREATE VIEW w AS SELECT 2; SELECT * FROM w", 2, 1},
		{"generic", "SELECT x AS t FROM |t", "items", "SELECT x AS t FROM items", 0, 1},
		{"generic", "SELECT |a.x FROM users a", "a", "SELECT a.x FROM users a", 1, 1},
		{"postgresql", "WITH x AS (SELECT * FROM x) SELECT |x.id FROM x", "y", "WITH y AS (SELECT * FROM x) SELECT y.id FROM y", 1, 2},
		{"postgresql", "SELECT |u.id FROM users AS u", "\"New Alias\"", "SELECT \"New Alias\".id FROM users AS \"New Alias\"", 1, 1},
		{"sqlserver", "SELECT * INTO [Users] FROM src; SELECT * FROM |users", "people", "SELECT * INTO [people] FROM src; SELECT * FROM people", 1, 1},
		{"bigquery", "SELECT * FROM `p.d.|users`", "people", "SELECT * FROM `p.d.people`", 0, 1},
		{"mysql", "SELECT * FROM |`users`", "`order`", "SELECT * FROM `order`", 0, 1},
		{"sqlite", "SELECT * FROM |users", "[order]", "SELECT * FROM [order]", 0, 1},
		{"generic", "-- text\r\nSELECT '😃é', |a.x FROM users a", "b", "-- text\r\nSELECT '😃é', b.x FROM users b", 1, 1},
	} {
		for _, enc := range []bool{true, false} {
			t.Run(fmt.Sprint(tc.d, enc, tc.sql), func(t *testing.T) {
				server := NewServer(strings.NewReader(""), io.Discard, log.New(io.Discard, "", 0))
				h := server.handler
				h.settings.dialect = tc.d
				if enc {
					h.negotiatePositionEncoding([]string{"utf-8"})
				}
				before, after, _ := strings.Cut(tc.sql, "|")
				sql := before + after
				server.Documents().Open("file:///x", "sql", 1, sql)
				server.Documents().Open("file:///other", "sql", 1, sql)
				pos := orderedPositions(sql, enc)(len(before))
				params := map[string]any{"textDocument": map[string]string{"uri": "file:///x"}, "position": pos, "newName": tc.newName}
				request := func(method string) any {
					raw, _ := json.Marshal(params)
					v, err := h.HandleRequest("textDocument/"+method, raw)
					if err != nil {
						t.Fatal(err)
					}
					return v
				}
				prep := request("prepareRename").(Range)
				if prep.Start != pos || prep.End.Character <= pos.Character {
					t.Fatal(prep)
				}
				for _, test := range []struct {
					method  string
					include bool
					count   int
				}{{"definition", false, tc.defs}, {"references", false, tc.refs}, {"references", true, tc.refs + tc.defs}} {
					params["context"] = ReferenceContext{test.include}
					locs := request(test.method).([]Location)
					if len(locs) != test.count {
						t.Fatalf("%s: got %v", test.method, locs)
					}
					for _, l := range locs {
						if l.URI != "file:///x" {
							t.Fatal(l)
						}
					}
				}
				changes := request("rename").(WorkspaceEdit).Changes
				if got := applyNavigationEdits(t, sql, changes["file:///x"], enc); got != tc.want || len(changes) != 1 {
					t.Fatalf("got %q", got)
				}
			})
		}
	}
}

func TestRenameRefusals(t *testing.T) {
	for _, tc := range []struct {
		d                  keywords.SQLDialect
		sql, name, message string
	}{
		{"postgresql", "SELECT * FROM |t;\nDO $$ BEGIN\n SELECT * FROM t; END $$", "u", "line 3"},
		{"postgresql", "SELECT * FROM |\"old table\";\nEXECUTE 'SELECT * FROM \"old table\"'", "u", "line 2"},
		{"sqlserver", "SELECT * FROM |t;\nSELECT OBJECT_ID(N'dbo.t')", "u", "line 2"},
		{"generic", "SELECT * FROM |t;\nSELECT 'SELECT * FROM t'", "u", "line 2"},
		{"generic", "SELECT * FROM |t;\nWITH c AS (SELECT 1) SELECT * FROM t", "c", "already used here"},
		{"postgresql", "SELECT * FROM |t;\nSELECT to_regclass((('t')))", "z", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nSELECT to_regclass('public.' || 't')", "z", "line 2"},
		{"sqlserver", "SELECT * FROM |t;\nSELECT OBJECT_ID(((N't')))", "z", "line 2"},
		{"postgresql", "WITH t AS (SELECT * FROM generate_series(1, 5) AS |n) SELECT t.n FROM t", "z", "line 1"},
		{"postgresql", "SELECT * FROM |p;\nANALYZE p", "z", "line 2"},
		{"sqlite", "SELECT * FROM |fts WHERE fts MATCH ?", "z", "line 1"},
		{"sqlite", "SELECT snippet(fts,0) FROM |fts", "z", "line 1"},
		{"sqlite", "INSERT INTO |fts(fts, rank) VALUES ('rebuild',1)", "z", "line 1"},
		{"mysql", "SELECT * FROM |t;\nSELECT foo.t.col FROM other", "z", "line 2"},
		{"mysql", "SELECT * FROM t |u UNION\nSELECT u.z FROM other", "z", "line 2"},
		{"postgresql", "WITH |c AS (SELECT 1)\nSELECT c.id FROM other", "z", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nCREATE TABLE other(t int);\nSELECT t.x FROM other", "z", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nGRANT SELECT ON other TO t", "z", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nCOMMENT ON COLUMN other.t IS 'a'", "z", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nCREATE TABLE t.x(a INT)", "z", "line 2"},
		{"sqlserver", "SELECT * FROM |inserted;\nSELECT inserted.id FROM other", "z", "line 2"},
		{"generic", "SELECT * FROM |t;\nSELECT (x FROM t; SELECT 1", "z", "line 2"},
		{"generic", "SELECT * FROM |t; SELECT * FROM u", "u", "already used here"},
		{"generic", "SELECT |u.x FROM t u JOIN b v ON u.x=v.x", "v", "already used here"},
		{"generic", "SELECT |u.x FROM t u WHERE EXISTS (SELECT u.y FROM b v)", "v", "already used here"},
		{"generic", "WITH |x AS (SELECT 1) SELECT * FROM t", "t", "already used here"},
		{"generic", "SELECT missing.col FROM t |u", "missing", "already used here"},
		{"generic", "SELECT * FROM |t", "SELECT", "quotes"},
		{"generic", "SELECT * FROM |t", "a.b", "quotes"},
		{"postgresql", "SELECT * FROM |t", "`no`", "quotes"},
		{"postgresql", "SELECT * FROM |t; SELECT * FROM \"t\"", "Mixed", "different objects"},
		{"generic", "SELECT row_to_json(u) FROM t |u", "v", "line 1"},
		{"postgresql", "SELECT t FROM |t", "v", "line 1"},
		{"redshift", "SELECT f(u) FROM t |u", "v", "line 1"},
		{"bigquery", "SELECT f(u) FROM t |u", "v", "line 1"},
		{"generic", "SELECT * FROM |t;\nEXEC p t", "u", "line 2"},
		{"generic", "SELECT * FROM |t;\nCOPY t TO 'out'", "u", "line 2"},
		{"generic", "SELECT * FROM |t;\nCREATE PROCEDURE p(t INT) AS SELECT 1", "u", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nDO $$ BEGIN SELECT * FROM t; END $$", "u", "line 2"},
		{"sqlserver", "SELECT * FROM |t;\nEXEC('SELECT * FROM t')", "u", "line 2"},
		{"sqlserver", "SELECT * FROM |t;\nSELECT OBJECT_ID('dbo.t')", "u", "line 2"},
		{"postgresql", "SELECT * FROM |t;\nSELECT to_regclass('t')", "u", "line 2"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			before, after, _ := strings.Cut(tc.sql, "|")
			r := resolveSymbols(before+after, tc.d)
			s := r.lookup(len(before))
			if s == nil {
				t.Fatal("missing symbol")
			}
			edits, err := r.rename(s, tc.name, false)
			if err == nil || !strings.Contains(err.Error(), tc.message) || len(edits) != 0 {
				t.Fatalf("expected %s, got %v %v", tc.message, edits, err)
			}
		})
	}
}

func TestNavigationWire(t *testing.T) {
	var input, output bytes.Buffer
	frame := func(message string) { fmt.Fprintf(&input, "Content-Length: %d\r\n\r\n%s", len(message), message) }
	frame(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"textDocument":{"rename":{"prepareSupport":true}}}}}`)
	frame(`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///t","version":1,"languageId":"sql","text":"SELECT u.x FROM users u"}}}`)
	for i, method := range []string{"definition", "references", "prepareRename", "rename", "rename", "definition"} {
		name := "v"
		if i == 4 {
			name = "SELECT"
		}
		col := 7
		if i == 5 {
			col = 9
		}
		frame(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"textDocument/%s","params":{"textDocument":{"uri":"file:///t"},"position":{"line":0,"character":%d},"newName":"%s"}}`, i+2, method, col, name))
	}
	frame(`{"jsonrpc":"2.0","id":8,"method":"shutdown"}`)
	s := NewServer(&input, &output, log.New(io.Discard, "", 0))
	if err := s.Run(); err != nil {
		t.Fatal(err)
	}
	responses := robustnessResponses(t, &output)
	caps := responses[1]["result"].(map[string]any)["capabilities"].(map[string]any)
	if caps["definitionProvider"] != true || caps["referencesProvider"] != true || caps["renameProvider"].(map[string]any)["prepareProvider"] != true {
		t.Fatal(caps)
	}
	for id := 2; id <= 5; id++ {
		if responses[id]["result"] == nil {
			t.Fatal(responses[id])
		}
	}
	if responses[6]["error"].(map[string]any)["code"] != float64(-32803) {
		t.Fatal(responses[6])
	}
	if v, ok := responses[7]["result"]; !ok || v != nil {
		t.Fatal(responses[7])
	}
}

func TestNavigationUnavailable(t *testing.T) {
	s := NewServer(strings.NewReader(""), io.Discard, log.New(io.Discard, "", 0))
	init, err := s.handler.handleInitialize(json.RawMessage(`{}`))
	if err != nil || init.Capabilities.RenameProvider != true {
		t.Fatal(init, err)
	}
	for _, sql := range []string{"", "SELECT col AS alias FROM users", "SELECT * FROM users" + strings.Repeat(" ", MaxDocumentSize)} {
		if sql != "" {
			s.Documents().Open("x", "sql", 1, sql)
		}
		for _, m := range []string{"definition", "references", "prepareRename", "rename"} {
			result, err := s.handler.HandleRequest("textDocument/"+m, json.RawMessage(`{"textDocument":{"uri":"x"},"position":{"line":0,"character":7},"newName":"x"}`))
			b, _ := json.Marshal(result)
			if string(b) != "null" || (err != nil) != (m == "rename") {
				t.Fatal(m, result, err)
			}
		}
	}
}

// Each marked word must be edited. Comparing the complete result also
// catches accidental edits to columns, other scopes and database links.
func TestReviewRename(t *testing.T) {
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{"generic", "SELECT * FROM |t|; CREATE VIEW v AS SELECT t FROM foo"},
		{"sqlserver", "SELECT * FROM |t|; UPDATE other SET id=3 OUTPUT inserted.t, deleted.t"},
		{"mysql", "SELECT * FROM a |u|; SELECT u.z FROM other"},
		{"postgresql", "INSERT INTO |t| (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = |t|.a RETURNING |t|.a"},
		{"sqlite", "INSERT INTO |t| (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = |t|.a RETURNING |t|.a"},
		{"mysql", "INSERT INTO |t| (a) VALUES (1) ON DUPLICATE KEY UPDATE b = |t|.b"},
		{"postgresql", "INSERT INTO t AS |x| (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = |x|.a"},
		{"sqlite", "INSERT INTO t AS |x| (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = |x|.a"},
		{"mysql", "INSERT INTO t (a) VALUES (1) AS |n| ON DUPLICATE KEY UPDATE a = |n|.a"},
		{"postgresql", "INSERT INTO |t| SELECT t2.a FROM t2 ON CONFLICT (a) DO UPDATE SET a=|t|.a"},
		{"postgresql", "INSERT INTO |t| SELECT t.a FROM t2 t ON CONFLICT (a) DO UPDATE SET a=|t|.a"},
		{"mysql", "SELECT |e|.id FROM emp |e| JOIN dept d ON |e|.id=d.id FOR UPDATE OF |e|, d"},
		{"postgresql", "SELECT * FROM emp e, |dept| FOR SHARE OF e, |dept|"},
		{"postgresql", "SELECT * FROM emp |e| FOR NO KEY UPDATE OF |e|"},
		{"postgresql", "SELECT * FROM emp |e| FOR KEY SHARE OF |e|"},
		{"oracle", "SELECT * FROM emp |e| FOR UPDATE OF e, |e|.id"},
		{"sqlserver", "SELECT * FROM emp |e| FOR UPDATE OF e"},
		{"mysql", "DELETE a, |b| FROM t a JOIN u |b| ON a.id=|b|.id"},
		{"mysql", "DELETE a.*, |b|.* FROM t a JOIN u |b| ON a.id=|b|.id"},
		{"mysql", "DELETE FROM a, |b| USING t a JOIN u |b| ON a.id=|b|.id"},
		{"sqlserver", "SELECT T.c FROM |x| CROSS APPLY |x|.d.nodes('/a') AS T(c)"},
		{"bigquery", "SELECT i.id FROM t |u|, |u|.items i"},
		{"redshift", "SELECT i.id FROM t |u|, |u|.items i"},
		{"bigquery", "SELECT (SELECT COUNT(*) FROM |u|.items i) FROM t |u|"},
		{"postgresql", "SELECT * FROM |p|; EXPLAIN ANALYZE SELECT * FROM |p|"},
		{"clickhouse", "SELECT |a|.id FROM |a| ANY LEFT JOIN b ON |a|.id=b.id"},
		{"clickhouse", "SELECT |a|.id FROM |a| ALL INNER JOIN b ON |a|.id=b.id"},
		{"clickhouse", "SELECT |a|.id FROM |a| ASOF JOIN b ON |a|.id=b.id"},
		{"clickhouse", "SELECT |a|.id FROM |a| SEMI JOIN b ON |a|.id=b.id"},
		{"clickhouse", "WITH |c| AS (SELECT * FROM t), (SELECT count() FROM |c|) AS x, y AS (SELECT * FROM |c|) SELECT * FROM y"},
		{"clickhouse", "WITH 1 AS x, |c| AS (SELECT * FROM t) SELECT * FROM |c|"},
		{"clickhouse", "WITH 1 AS x, c AS (SELECT * FROM |t|) SELECT * FROM c"},
		{"oracle", "WITH |c| (id) AS (SELECT id FROM t) SEARCH DEPTH FIRST BY id SET x CYCLE id SET y TO 'Y' DEFAULT 'N' SELECT * FROM |c|"},
		{"postgresql", "WITH RECURSIVE |c| AS (SELECT 1 AS id) CYCLE id SET y USING p SELECT * FROM |c|"},
		{"oracle", "SELECT * FROM a; SELECT * FROM |a|@link; SELECT * FROM |a|@link; SELECT * FROM a@other"},
		{"oracle", "SELECT * FROM |a|; SELECT * FROM a@link"},
		{"oracle", "SELECT * FROM x, emp |e| WHERE x.id=|e|.id(+)"},
		{"postgresql", "CREATE TABLE p1 PARTITION OF |p| FOR VALUES IN (1)"},
		{"postgresql", "CREATE TABLE p1 (id int) INHERITS (|p|)"},
		{"postgresql", "ALTER TABLE p ATTACH PARTITION |q| FOR VALUES IN (1)"},
		{"postgresql", "ALTER TABLE p DETACH PARTITION |q|"},
		{"snowflake", "ALTER TABLE a SWAP WITH |b|"},
		{"postgresql", "ALTER TABLE a RENAME TO |c|"},
		{"mysql", "ALTER TABLE a RENAME |c|"},
		{"clickhouse", "CREATE MATERIALIZED VIEW v TO |dest| AS SELECT * FROM src"},
		{"clickhouse", "CREATE TABLE d AS |t|"},
		{"clickhouse", "CREATE TABLE d (id UInt64) ENGINE = Distributed(c, db, |t|)"},
		{"postgresql", "INSERT INTO z TABLE |x|"},
		{"postgresql", "COMMENT ON COLUMN app.|p|.a IS 'description'"},
		{"postgresql", "COMMENT ON COLUMN |p|.a IS 'description'"},
		{"bigquery", "SELECT x.a FROM my-proj.ds.|t| x WHERE x.a=1"},
		{"bigquery", "SELECT |x|.a FROM my-proj.ds.t |x| WHERE |x|.a=1"},
		{"sqlserver", "IF EXISTS (SELECT 1 FROM |t|) PRINT 1"},
		{"sqlserver", "IF NOT EXISTS (SELECT 1 FROM |t|) PRINT 1"},
		{"sqlserver", "WHILE EXISTS (SELECT 1 FROM |t|) PRINT 1"},
		{"sqlserver", "SET @a = (SELECT id FROM |t|)"},
		{"sqlserver", "DECLARE @x INT = (SELECT id FROM |t|)"},
		{"sqlserver", "RETURN (SELECT id FROM |t|)"},
		{"sqlserver", "PRINT (SELECT id FROM |t|)"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			parts := strings.Split(tc.sql, "|")
			sql := strings.Join(parts, "")
			r := resolveSymbols(sql, tc.d)
			sym := r.lookup(len(parts[0]))
			if sym == nil {
				t.Fatal("missing symbol")
			}
			for i := 1; i < len(parts); i += 2 {
				parts[i] = "renamed_obj"
			}
			edits, err := r.rename(sym, "renamed_obj", true)
			if err != nil {
				t.Fatal(err)
			}
			if got := applyNavigationEdits(t, sql, edits, true); got != strings.Join(parts, "") {
				t.Errorf("got %s", got)
			}
		})
	}
}

// The keywords of the statement are not uses of a name such as "select".
// A bare word that can be a column or a whole row still refuses.
func TestRenameToQuotedKeyword(t *testing.T) {
	for _, tc := range []struct {
		d             keywords.SQLDialect
		sql, old, new string
		want          string // empty when refused
	}{
		{"postgresql", "SELECT a.id FROM users a", "a.", `"select"`, `SELECT "select".id FROM users "select"`},
		{"generic", "SELECT a.id FROM users a", "a.", `"from"`, `SELECT "from".id FROM users "from"`},
		{"redshift", "SELECT a.id FROM users a", "a.", `"select"`, `SELECT "select".id FROM users "select"`},
		{"sqlite", "SELECT a.id FROM users a WHERE a.id IN (1)", "a.", "[WHERE]", "SELECT [WHERE].id FROM users [WHERE] WHERE [WHERE].id IN (1)"},
		{"bigquery", "SELECT a.id FROM users a", "a.", "`select`", "SELECT `select`.id FROM users `select`"},
		{"postgresql", "WITH c AS (SELECT 1) SELECT * FROM c", "c AS", `"with"`, `WITH "with" AS (SELECT 1) SELECT * FROM "with"`},
		{"postgresql", "CREATE TABLE t (id int); SELECT t.id FROM t", "t (", `"table"`, `CREATE TABLE "table" (id int); SELECT "table".id FROM "table"`},
		{"postgresql", "SELECT name, a.id FROM users a", "a.", `"name"`, ""},
		{"postgresql", `SELECT "select", a.id FROM users a`, "a.", `"select"`, ""},
	} {
		r := resolveSymbols(tc.sql, tc.d)
		edits, err := r.rename(r.lookup(strings.Index(tc.sql, tc.old)), tc.new, true)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: %s: rename to %s was not refused", tc.d, tc.sql, tc.new)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %s: %v", tc.d, tc.sql, err)
			continue
		}
		if got := applyNavigationEdits(t, tc.sql, edits, true); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.d, got, tc.want)
		}
	}
}
