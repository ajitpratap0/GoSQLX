// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestNamedRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, name string
	}{
		{my, pg, "SELECT a XOR b", "XOR operator"},
		{mar, rs, "SELECT a xor b", "XOR operator"},
		{pg, bq, "SELECT name ILIKE 'a%' FROM t", "ILIKE"},
		{sf, bq, "SELECT name ILIKE ANY ('a%', 'b%') FROM t", "ILIKE ANY"},
		{sl, pg, "SELECT a MATCH 'word'", "MATCH"},
		{sl, rs, "SELECT a NOT GLOB 'a*'", "GLOB"},
		{my, pg, "SELECT a SOUNDS LIKE b", "SOUNDS LIKE"},
		{sl, pg, "SELECT a IS b", "SQLite IS"},
		{sl, pg, "SELECT a IS NOT b", "SQLite IS NOT"},
		{my, sl, "SELECT a <=> b", "<=>"},
		{my, pg, "SELECT !x", "! operator"},
		{sl, pg, "SELECT a == b", "=="},
		{sl, pg, "SELECT a IN ()", "IN ()"},
		{sl, pg, "SELECT a IN t", "IN table"},
		{my, pg, "INSERT INTO t () VALUES ()", "INSERT () VALUES ()"},
		{my, pg, "SELECT SQL_CALC_FOUND_ROWS * FROM t LIMIT 10", "SQL_CALC_FOUND_ROWS"},
		{my, pg, "SELECT SQL_NO_CACHE t.x FROM t", "SQL_NO_CACHE"},
		{my, sf, "SELECT BINARY 'abc'", "BINARY"},
		{my, pg, "SELECT INTERVAL(5, 1, 10, 20)", "INTERVAL()"},
		{my, ms, "SELECT * FROM JSON_TABLE(doc, '$' COLUMNS (x INT PATH '$.x')) jt", "JSON_TABLE"},
		{my, ora, "SELECT * FROM t WHERE (a,b) = (SELECT x,y FROM u LIMIT 1)", "LIMIT in a subquery"},
		{my, bq, "SELECT * FROM t INTO OUTFILE 'a'", "INTO OUTFILE"},
		{my, pg, "SELECT * FROM t LOCK IN SHARE MODE", "LOCK IN SHARE MODE"},
		{mar, pg, "SELECT * FROM t LIMIT 1 ROWS EXAMINED 10", "ROWS EXAMINED"},
		{mar, pg, "DELETE HISTORY FROM t BEFORE SYSTEM_TIME '2024-01-01'", "DELETE HISTORY"},
		{bq, rs, "SELECT AS STRUCT 1 AS a", "SELECT AS STRUCT"},
		{bq, rs, "SELECT AS VALUE 1", "SELECT AS VALUE"},
		{ms, bq, "SELECT x FROM t FOR JSON PATH", "FOR JSON"},
		{ms, pg, "SELECT x FROM t FOR XML PATH", "FOR XML"},
		{ms, pg, "SELECT * INTO #tmp FROM t", "SELECT ... INTO"},
		{ms, pg, "SELECT * FROM #tmp", "temporary table"},
		{ms, pg, "SELECT * FROM db..t", "omitted schema"},
		{ms, pg, "CREATE TABLE #tmp (i INT)", "#temporary table"},
		{ms, pg, "DROP TABLE #tmp", "#temporary table"},
		{ms, bq, "SELECT N'snow'", "N'...' literal"},
		{sl, bq, "SELECT X'ff'", "X'...' literal"},
		{ms, my, "SELECT * FROM OPENROWSET(BULK 'file', SINGLE_CLOB) AS x", "OPENROWSET"},
		{ms, rs, "SELECT * FROM t FOR SYSTEM_TIME AS OF '2024-01-01'", "FOR SYSTEM_TIME"},
		{ms, pg, "EXEC sp_help", "EXEC"},
		{ora, pg, "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2))", "PIVOT"},
		{ora, my, "SELECT * FROM t UNPIVOT (v FOR k IN (a,b))", "UNPIVOT"},
		{ora, rs, "SELECT * FROM s MODEL DIMENSION BY (yr) MEASURES (sales) RULES (sales[2001] = 2)", "MODEL"},
		{ora, pg, "SELECT * FROM t AS OF SCN 123", "AS OF SCN"},
		{ora, pg, "SELECT * FROM t VERSIONS BETWEEN SCN 1 AND 2", "VERSIONS BETWEEN"},
		{ora, pg, "SELECT * FROM t@prod", "database link @prod"},
		{ora, pg, "SELECT * FROM t PARTITION (p1)", "PARTITION"},
		{ora, bq, "SELECT LEVEL FROM dual CONNECT BY LEVEL <= 3", "CONNECT BY"},
		{ora, pg, "SELECT CAST(MULTISET(SELECT a FROM t) AS foo) FROM dual", "MULTISET"},
		{ora, my, "SELECT JSON_OBJECT('a' VALUE x) FROM t", "JSON_OBJECT"},
		{ora, pg, "INSERT ALL INTO t (a) VALUES (a) SELECT a FROM s", "INSERT ALL"},
		{ora, pg, "INSERT INTO t SELECT * FROM s LOG ERRORS INTO err", "LOG ERRORS"},
		{sl, pg, "PRAGMA foreign_keys = ON", "PRAGMA foreign_keys"},
		{sl, pg, "BEGIN IMMEDIATE", "BEGIN"},
		{sl, pg, "CREATE TABLE t (a, b)", "column without a type"},
		{sl, bq, "UPDATE OR IGNORE t SET a = 1", "UPDATE OR IGNORE"},
		{my, bq, "SHOW TABLES", "SHOW"},
		{my, pg, "USE app", "USE"},
		{ch, pg, "SYSTEM RELOAD DICTIONARY d", "SYSTEM"},
		{pg, my, "LISTEN news", "LISTEN"},
		{pg, my, "UPDATE ONLY t SET x = 1", "UPDATE ONLY"},
		{pg, sl, "SELECT * FROM ONLY t", "FROM ONLY"},
		{pg, my, "SELECT (s.a).field FROM s", "field access"},
		{pg, sl, "SELECT a::int[] FROM t", "int[]"},
		{pg, sf, "SELECT a[1:2] FROM t", "array slice"},
		{pg, bq, "SELECT * FROM unnest(ARRAY[1,2]) WITH ORDINALITY AS t(v, i)", "WITH ORDINALITY"},
		{pg, my, "SELECT * FROM jsonb_to_recordset('[]'::jsonb) AS t(a int)", "typed column alias"},
		{sf, pg, "SELECT v:a.b FROM t", "Snowflake : path"},
		{sf, pg, "SELECT * FROM t AT (OFFSET => -60)", "AT time travel"},
		{sf, pg, "SELECT * EXCLUDE (v) FROM t", "* EXCLUDE"},
		{sf, pg, "SELECT * REPLACE (UPPER(v) AS v) FROM t", "* REPLACE"},
		{sf, pg, "SELECT * ILIKE 'a%' FROM t", "* ILIKE"},
		{sf, pg, "SELECT * FROM a ASOF JOIN b MATCH_CONDITION (a.ts >= b.ts) ON a.id = b.id", "ASOF JOIN"},
		{sf, pg, "CREATE TABLE dst CLONE src", "CLONE"},
		{sf, my, "ALTER TABLE dst SWAP WITH src", "SWAP WITH"},
		{sf, bq, "INSERT OVERWRITE INTO t SELECT * FROM s", "INSERT OVERWRITE"},
		{ch, bq, "SELECT * FROM t PREWHERE x = 1", "PREWHERE"},
		{ch, bq, "SELECT * FROM t LIMIT 2 BY x", "LIMIT .. BY"},
		{ch, rs, "SELECT * FROM t SETTINGS max_threads = 4", "SETTINGS"},
		{ch, bq, "SELECT * FROM t FORMAT JSON", "FORMAT"},
		{ch, bq, "SELECT * FROM t FINAL", "FINAL"},
		{ch, bq, "SELECT * FROM t SAMPLE 0.1", "SAMPLE"},
		{ch, bq, "SELECT id, tag FROM t ARRAY JOIN tags AS tag", "ARRAY JOIN"},
		{ch, pg, "SELECT * FROM a AS x LEFT ANTI JOIN b ON x.id=b.id", "ANTI JOIN"},
		{ch, pg, "SELECT * FROM a AS x LEFT SEMI JOIN b ON x.id=b.id", "SEMI JOIN"},
		{ch, pg, "SELECT * FROM a AS x ANY LEFT JOIN b ON x.id=b.id", "ANY JOIN"},
		{ch, pg, "WITH 7 AS days SELECT days", "WITH expression AS days"},
		{ch, pg, "SELECT quantile(0.9)(x) FROM t", "quantile(...)(...)"},
		{ch, pg, "SELECT a ? 1 : 0 FROM t", "?: conditional"},
		{ch, pg, "SELECT CAST(x, 'UInt32')", "CAST(value, 'type')"},
		{ch, pg, "SELECT extract(s, 'a') FROM t", "extract()"},
		{ch, bq, "SELECT * FROM cluster('c', default.events)", "cluster()"},
		{ch, pg, "SELECT t.1 FROM t", "tuple field .1"},
		{ch, pg, "SELECT * FROM t ORDER BY ALL", "ORDER BY ALL"},
		{ch, bq, "SELECT n FROM t ORDER BY n WITH FILL FROM 0 TO 20", "WITH FILL"},
		{ch, bq, "SELECT table FROM system.tables", "column name table"},
		{ch, rs, "SELECT COLUMNS('a|b') APPLY (sum) FROM t", "* APPLY"},
		{ch, rs, "SELECT [1,2]", "array literal"},
		{ch, bq, "CREATE TABLE t (x UInt64) ENGINE = MergeTree ORDER BY x", "ENGINE"},
		{ch, bq, "CREATE MATERIALIZED VIEW v TO dst AS SELECT x FROM src", "MATERIALIZED VIEW ... TO"},
		{ch, my, "ALTER TABLE t UPDATE x = 1 WHERE id = 2", "ALTER TABLE UPDATE"},
		{ch, my, "ALTER TABLE t DELETE WHERE id = 2", "ALTER TABLE DELETE"},
		{ch, pg, "ALTER TABLE t ON CLUSTER c ADD COLUMN x UInt8", "ON CLUSTER"},
		{my, sf, "ALTER TABLE t ENGINE=InnoDB", "ENGINE"},
		{my, ms, "ALTER TABLE t ADD COLUMN x INT AFTER a", "ADD COLUMN AFTER"},
		{my, ms, "ALTER TABLE t CHANGE COLUMN a b INT", "CHANGE COLUMN"},
		{my, ms, "ALTER TABLE t MODIFY COLUMN x INT", "MODIFY COLUMN"},
		{my, ms, "ALTER TABLE t DROP FOREIGN KEY fk", "DROP FOREIGN KEY"},
		{mar, sf, "ALTER TABLE t ADD INDEX IF NOT EXISTS ix (x)", "ADD INDEX"},
		{my, sf, "ALTER TABLE t DROP INDEX ix", "DROP INDEX"},
		{my, bq, "CREATE TABLE t (x INT COMMENT 'value')", "COMMENT"},
		{my, pg, "CREATE TABLE t (x TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP)", "ON UPDATE"},
	} {
		e := wantRefusal(t, tc.sql, tc.from, tc.to, tc.name)
		if e != nil && (e.Pos.Line == 0 || e.Pos.Column == 0 || e.Hint == "" || e.Cause != nil) {
			t.Errorf("%s to %s %q: incomplete named refusal %#v", tc.from, tc.to, tc.sql, e)
		}
	}
}

func TestNamedRefusalsKeepTranslations(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{my, mar, "SELECT a XOR b", "SELECT a XOR b"},
		{my, pg, "SELECT 'XOR', a AS pivot FROM t", "SELECT 'XOR', a AS pivot FROM t"},
		{pg, my, "SELECT a::int FROM t", "SELECT CAST(a AS SIGNED) FROM t"},
		{pg, my, "SELECT a ILIKE 'a%' FROM t", "SELECT LOWER(a) LIKE LOWER('a%') FROM t"},
		{pg, rs, "SELECT a ILIKE 'a%' FROM t", "SELECT a ILIKE 'a%' FROM t"},
		{ms, pg, "SELECT * FROM t CROSS APPLY (SELECT x) AS s", "SELECT * FROM t CROSS JOIN LATERAL (SELECT x) s"},
		{ms, pg, "SELECT * FROM t OUTER APPLY (SELECT x) AS s", "SELECT * FROM t LEFT JOIN LATERAL (SELECT x) s ON TRUE"},
		{my, pg, "SELECT * FROM t USE INDEX (ix)", "SELECT * FROM t"},
		{ms, pg, "SELECT a INTO dst FROM src", "SELECT a INTO dst FROM src"},
		{ora, bq, "SELECT :id FROM dual", "SELECT @id FROM dual"},
		{ms, my, `SELECT 1 AS "two words"`, "SELECT 1 AS `two words`"},
		{sl, pg, "SELECT x IS TRUE FROM t", "SELECT x IS TRUE FROM t"},
		{pg, my, "SELECT any_value(a) FROM t", "SELECT any_value(a) FROM t"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

func TestNamedRefusalLocations(t *testing.T) {
	const sql = "SELECT 1;\nSELECT a XOR b,\n c XOR d"
	_, err := Transpile(sql, my, pg)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 2 {
		t.Fatalf("expected both XOR operators, got %v", err)
	}
	for i, pos := range []models.Location{{Line: 2, Column: 10}, {Line: 3, Column: 4}} {
		e := all.Errors[i]
		if e.Pos != pos || e.Statement != 2 || e.Output || e.Hint == "" || !strings.Contains(e.Error(), "XOR operator is not supported in postgresql") {
			t.Errorf("unexpected refusal %#v", e)
		}
	}
}

// A synthetic target failure exercises the last resort independently of
// which source constructs the parser and the rewrite rules support today.
func TestNamedVerificationFallback(t *testing.T) {
	name := strings.Repeat("界", 48)
	sql := "SELECT ';';\n  SELECT a, " + name + " FROM t"
	tree, err := parser.ParseWithDialect(sql, pg)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	out := "SELECT ';'; SELECT a, " + name + " FROM t"
	cause := errors.New("expected a different token")
	failure := &UnsupportedConstructError{Output: true, Target: my, Cause: cause, Pos: models.Location{Line: 1, Column: strings.Index(out, name) + 1}}
	r := refusals{to: my}
	nameVerification(tree, sql, out, pg, &r, failure)
	e, ok := errors.AsType[*UnsupportedConstructError](r.err(tree))
	if !ok || e.Output || e.Target != my || e.Pos != (models.Location{Line: 2, Column: 3}) ||
		!errors.Is(e, cause) || !strings.Contains(e.Reason, cause.Error()) ||
		!utf8.ValidString(e.Construct) || e.Construct != strings.Repeat("界", 40) || e.Hint == "" {
		t.Fatalf("unexpected fallback %#v", e)
	}
}

func TestNamedRefusalsKeepEarlierErrors(t *testing.T) {
	_, err := Transpile("SELECT a XOR b; SELECT INTERVAL(5,1,10); SELECT !c", my, pg)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 3 {
		t.Fatalf("expected three refusals, got %v", err)
	}
	for i, name := range []string{"XOR", "INTERVAL", "! operator"} {
		if e := all.Errors[i]; e.Statement != i+1 || !strings.Contains(e.Construct, name) || e.Output || e.Hint == "" {
			t.Errorf("unexpected refusal %#v", e)
		}
	}
}

// These forms already have dedicated refusals before verification.
func TestNamedRefusalsKeepDedicatedChecks(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, name string
	}{
		{ms, sl, "SELECT * FROM t CROSS APPLY (SELECT x) s", "CROSS APPLY"},
		{ms, sl, "SELECT * FROM t OUTER APPLY (SELECT x) s", "OUTER APPLY"},
		{sl, pg, "SELECT a COLLATE NOCASE FROM t", "COLLATE NOCASE"},
		{ora, pg, "SELECT :id FROM dual", ":id"},
		{pg, sl, "SELECT * FROM generate_series(1,3)", "GENERATE_SERIES"},
		{ch, pg, "SELECT * FROM numbers(10)", "NUMBERS"},
		{ora, pg, "SELECT seq.NEXTVAL FROM dual", "NEXTVAL"},
		{ora, pg, "SELECT ROWNUM FROM t", "ROWNUM"},
		{ora, pg, "SELECT * FROM a,b WHERE a.k=b.k(+)", "(+)"},
		{sl, pg, "SELECT date('now','+1 day')", "date()"},
		{my, pg, "SELECT DATEDIFF(a,b)", "DATEDIFF"},
		{ch, pg, "SELECT any(x) FROM t", "any()"},
		{sl, my, "UPDATE t SET (a,b)=(1,2)", "SET (a, b)"},
		{my, pg, "UPDATE t LEFT JOIN u ON t.a=u.a SET t.x=u.x", "LEFT JOIN"},
		{pg, my, "SELECT a = ANY(ARRAY[1,2])", "ANY"},
		{pg, sl, "SELECT DATE '2020-01-31' + INTERVAL '1 month'", "INTERVAL"},
	} {
		wantRefusal(t, tc.sql, tc.from, tc.to, tc.name)
	}
}

func TestNamedRefusalsSkipUserFunctions(t *testing.T) {
	for _, tc := range []struct {
		from keywords.SQLDialect
		name string
	}{
		{ch, "any"}, {ch, "extract"}, {ch, "cluster"}, {my, "INTERVAL"}, {ora, "JSON_TABLE"}, {ora, "MULTISET"}, {ora, "JSON_OBJECT"}, {ms, "OPENROWSET"},
	} {
		d := rejectedStatement{hazardWalk: hazardWalk{from: tc.from, to: sl}}
		d.call(&ast.FunctionCall{Name: tc.name, NameQuote: ast.QuotedName('"')})
		d.call(&ast.FunctionCall{Name: "app." + tc.name})
		d.from = pg
		d.call(&ast.FunctionCall{Name: tc.name})
		if len(d.found) != 0 {
			t.Errorf("classified %q as a built-in: %v", tc.name, d.found)
		}
	}
}

func TestNamedRefusalRepeatedToken(t *testing.T) {
	const sql = "SELECT a, a AS last_col FROM t; SELECT 2"
	tree, err := parser.ParseWithDialect(sql, pg)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	const out = "SELECT a, a AS last_col FROM t"
	got := sourceNear(tree, 0, sql, out, pg, my, models.Location{Line: 1, Column: 11})
	if !strings.HasPrefix(got, "a AS last_col") || strings.Contains(got, "SELECT 2") {
		t.Errorf("matched %q instead of the second a", got)
	}
}

// CheckVerificationCorpus splits each file in its own dialect and checks
// every ordered pair. It includes fixtures the source parser may reject.
func CheckVerificationCorpus(t *testing.T, split func(file, sql string) []string) {
	t.Helper()
	exceptions := map[string]bool{}
	if len(exceptions) != 0 {
		t.Fatal("every verification failure must name its source construct")
	}
	type statement struct {
		file, sql string
		index     int
	}
	var statements []statement
	root := filepath.Join("..", "..", "testdata")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || filepath.Ext(path) != ".sql" {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, sql := range split(filepath.ToSlash(rel), string(data)) {
			statements = append(statements, statement{rel, sql, i})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) == 0 {
		t.Fatal("no SQL statements found")
	}
	forEachDialectPair(t, "corpus", keywords.AllDialects(), func(t *testing.T, _, _ int, from, to keywords.SQLDialect) {
		if from == to {
			return
		}
		for _, st := range statements {
			_, err := Transpile(st.sql, from, to)
			if err == nil {
				continue
			}
			msg := err.Error()
			bare := strings.HasPrefix(msg, "verify:") || strings.Contains(msg, "the rendered SQL is not valid")
			if all, ok := errors.AsType[*UnsupportedConstructsError](err); ok {
				for _, e := range all.Errors {
					bare = bare || e.Output
				}
			} else if e, ok := errors.AsType[*UnsupportedConstructError](err); ok {
				bare = bare || e.Output
			}
			if bare {
				key := fmt.Sprintf("%s#%d %s to %s", st.file, st.index, from, to)
				if !exceptions[key] {
					t.Errorf("%s returned only an output parse error: %v", key, err)
				}
			}
		}
	})
}
