// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
)

// sourceCaseOrderCases are inputs whose renderer output moves, adds or drops
// a case-significant word relative to the source, with a word of the same
// class (equal ignoring case) spelled differently elsewhere, so that skipping
// RestoreSourceCase would change the output: clauses the parser accepts in an
// order the renderer does not write them in, a clause written twice that the
// renderer writes once, a string or quoted name the parser reads as a syntax
// word, and a keyword name the renderer delimits. Each has a canonical form
// that must still certify, so the taint stays narrow.
var sourceCaseOrderCases = []struct {
	name      string
	dialects  []string
	sql       string
	canonical string // "" when no certified form applies
}{
	// Star modifiers: ILIKE, EXCEPT / EXCLUDE, REPLACE, APPLY, RENAME.
	{"replace-except", []string{"bigquery"},
		"SELECT * REPLACE (x AS y) EXCEPT (X) FROM t",
		"SELECT * EXCEPT (X) REPLACE (x AS y) FROM t"},
	{"qualified-replace-except", []string{"bigquery"},
		"SELECT A.* REPLACE (x AS y) EXCEPT (X) FROM t AS A",
		"SELECT A.* EXCEPT (X) REPLACE (x AS y) FROM t AS A"},
	{"rename-exclude", []string{"snowflake"},
		"SELECT * RENAME (x AS y) EXCLUDE (X) FROM t",
		"SELECT * EXCLUDE (X) RENAME (x AS y) FROM t"},
	{"replace-exclude", []string{"snowflake"},
		"SELECT * REPLACE (x AS y) EXCLUDE (X) FROM t",
		"SELECT * EXCLUDE (X) REPLACE (x AS y) FROM t"},
	{"rename-replace", []string{"snowflake"},
		"SELECT * RENAME (x AS y) REPLACE (X AS z) FROM t",
		"SELECT * REPLACE (X AS z) RENAME (x AS y) FROM t"},
	{"apply-except", []string{"clickhouse"},
		"SELECT * APPLY (f) EXCEPT (F) FROM t",
		"SELECT * EXCEPT (F) APPLY (f) FROM t"},
	{"apply-replace", []string{"clickhouse"},
		"SELECT * APPLY (f) REPLACE (F AS g) FROM t",
		"SELECT * REPLACE (F AS g) APPLY (f) FROM t"},

	// ClickHouse FORMAT before SETTINGS, WITH FILL sub-clauses, WITH TOTALS
	// twice, MATCH with parameters.
	{"format-settings", []string{"clickhouse"},
		"SELECT a FROM t FORMAT json SETTINGS JSON = 1",
		"SELECT a FROM t SETTINGS JSON = 1 FORMAT json"},
	{"outfile-format-settings", []string{"clickhouse"},
		"SELECT a FROM t INTO OUTFILE 'f' FORMAT json SETTINGS JSON = 1",
		"SELECT a FROM t INTO OUTFILE 'f' SETTINGS JSON = 1 FORMAT json"},
	{"fill-to-from", []string{"clickhouse"},
		"SELECT a FROM t ORDER BY a WITH FILL TO x FROM X",
		"SELECT a FROM t ORDER BY a WITH FILL FROM X TO x"},
	{"fill-step-from-to", []string{"clickhouse"},
		"SELECT a FROM t ORDER BY a WITH FILL STEP x FROM X TO 3",
		"SELECT a FROM t ORDER BY a WITH FILL FROM X TO 3 STEP x"},
	{"totals-twice", []string{"clickhouse"},
		"SELECT a FROM t GROUP BY a WITH TOTALS WITH TOTALS HAVING totals > 0",
		"SELECT a FROM t GROUP BY a WITH TOTALS HAVING totals > 0"},
	{"match-parameters", []string{"clickhouse"},
		"SELECT MATCH (a) (A) AGAINST ('x') FROM t",
		""},

	// EXTRACT with the field as a string or quoted name.
	{"extract-string", []string{"", "postgresql", "mysql", "mariadb", "sqlite"},
		"SELECT EXTRACT('DAY' FROM a), day FROM t",
		"SELECT EXTRACT(DAY FROM a), day FROM t"},
	{"extract-quoted", []string{"postgresql"},
		`SELECT EXTRACT("day" FROM a), DAY FROM t`,
		"SELECT EXTRACT(DAY FROM a), day FROM t"},

	// Table reference parts on the other side of the alias.
	{"tablesample-alias", []string{"", "postgresql"},
		"SELECT a FROM t TABLESAMPLE SYSTEM (10) AS system",
		"SELECT a FROM t AS system TABLESAMPLE SYSTEM (10)"},
	{"tablesample-alias-snowflake", []string{"snowflake"},
		"SELECT a FROM t TABLESAMPLE SYSTEM (10) system",
		"SELECT a FROM t system TABLESAMPLE SYSTEM (10)"},
	{"alias-tablesample-oracle", []string{"oracle"},
		"SELECT a FROM t system TABLESAMPLE SYSTEM (10)",
		"SELECT a FROM t TABLESAMPLE SYSTEM (10) system"},
	{"alias-for-path", []string{"sqlserver"},
		"SELECT a FROM t AS path FOR PATH",
		"SELECT a FROM t FOR PATH AS path"},
	{"apply-arguments-twice", []string{"sqlserver"},
		"SELECT a FROM t CROSS APPLY fx OUTER APPLY g (t.a)(T.A) y",
		""},

	// Clauses after the locking clause.
	{"lock-into", []string{"mysql", "mariadb"},
		"SELECT a FROM t LOCK IN SHARE MODE INTO mode",
		"SELECT a FROM t INTO mode LOCK IN SHARE MODE"},
	{"lock-limit", []string{"postgresql"},
		"SELECT a FROM t FOR UPDATE OF lim LIMIT (SELECT Lim FROM u)",
		"SELECT a FROM t LIMIT (SELECT Lim FROM u) FOR UPDATE OF lim"},
	{"rows-examined-offset", []string{"mariadb"},
		"SELECT a FROM t LIMIT 1 ROWS EXAMINED x OFFSET X",
		"SELECT a FROM t LIMIT 1 OFFSET X ROWS EXAMINED x"},

	// ORDER BY after a parenthesized query merged before its tail clauses.
	{"paren-format", []string{"clickhouse"},
		"(SELECT a FROM t FORMAT JSON) ORDER BY json",
		"(SELECT a FROM t ORDER BY json FORMAT JSON)"},
	{"paren-into", []string{"mysql"},
		"(SELECT a FROM t INTO mode) ORDER BY Mode",
		"(SELECT a FROM t ORDER BY Mode INTO mode)"},
	{"paren-for-json", []string{"sqlserver"},
		"(SELECT a FROM t FOR JSON PATH) ORDER BY path",
		"(SELECT a FROM t ORDER BY path FOR JSON PATH)"},
	{"paren-option", []string{"sqlserver"},
		"(SELECT a FROM t OPTION (RECOMPILE)) ORDER BY recompile",
		"(SELECT a FROM t ORDER BY recompile OPTION (RECOMPILE))"},

	// Words the renderer adds, drops or delimits.
	{"unique-without-keys", []string{"postgresql"},
		"SELECT JSON_OBJECTAGG(KEY a VALUE b WITH UNIQUE), keys FROM t",
		"SELECT JSON_OBJECTAGG(KEY a VALUE b WITH UNIQUE KEYS), keys FROM t"},
	{"keyword-table-delimited", []string{"mariadb"},
		"SELECT 1 FROM ROW T JOIN U ON U.Row = T.ROW",
		"SELECT 1 FROM R T JOIN U ON U.Row = T.ROW"},
	{"keyword-table-delimited-mysql", []string{"mysql"},
		"SELECT 1 FROM CURRENT T WHERE T.current = U.CURRENT",
		"SELECT 1 FROM C T WHERE T.current = U.CURRENT"},
	{"string-ordinality", []string{"postgresql"},
		"SELECT Ordinality FROM f() WITH 'ORDINALITY' AS x(a, ordinality)",
		"SELECT Ordinality FROM f() WITH ORDINALITY AS x(a, ordinality)"},
	{"quoted-name-unquoted-keyword-quoted", []string{"mariadb"},
		"SELECT 1 FROM `T` ROW JOIN U ON U.Row = T.ROW",
		"SELECT 1 FROM `T` R JOIN U ON U.Row = T.ROW"},
	{"double-quoted-string-word", []string{"bigquery"},
		`SELECT * FROM t UNPIVOT "INCLUDE" NULLS (v FOR k IN (a, b)) u WHERE include = 1 AND INCLUDE = 2`,
		"SELECT * FROM t UNPIVOT INCLUDE NULLS (v FOR k IN (a, b)) u WHERE include = 1 AND INCLUDE = 2"},
	{"type-parameters-run-together", []string{"bigquery"},
		"SELECT ARRAY<STRING(x y)>['a'], X, Y FROM t",
		"SELECT ARRAY<STRING(2)>['a'], X, Y FROM t"},
	{"type-parameters-run-together-as", []string{"bigquery"},
		"SELECT ARRAY<STRING(2 AS y)>['a'], Y FROM t",
		"SELECT ARRAY<STRING(2)>['a'], Y FROM t"},
	{"parametric-separator", []string{"clickhouse"},
		"SELECT groupConcat(a SEPARATOR '|')(separator) FROM t",
		"SELECT groupConcat(separator)(a) FROM t"},
	{"match-recognize-rows-per-match", []string{"oracle"},
		"SELECT * FROM t MATCH_RECOGNIZE (ORDER BY b ALL MATCH ROWS PER PATTERN (x+) DEFINE x AS b > 0)",
		"SELECT * FROM t MATCH_RECOGNIZE (ORDER BY b ALL ROWS PER MATCH PATTERN (x+) DEFINE x AS b > 0)"},
	// A string or delimited token read as a syntax word, behind a literal,
	// comment or escape that a hand-written output scanner misreads in the
	// dialect (backslash escapes outside MySQL, BigQuery # comments, nested
	// block comments), and with dialect aliases.
	{"unpivot-string-include-backslash", []string{"bigquery", "BigQuery"},
		`SELECT 'a\'\'' FROM T UNPIVOT 'INCLUDE' NULLS (V FOR K IN (A, B)) U WHERE include = 1`,
		`SELECT 'a\'\'' FROM T UNPIVOT INCLUDE NULLS (V FOR K IN (A, B)) U WHERE include = 1`},
	{"unpivot-string-include-two-escapes", []string{"bigquery"},
		`SELECT 'a\'b', 'c\'d', include FROM T UNPIVOT 'INCLUDE' NULLS (V FOR K IN (A, B)) U WHERE INCLUDE = 1`,
		`SELECT 'a\'b', 'c\'d', include FROM T UNPIVOT INCLUDE NULLS (V FOR K IN (A, B)) U WHERE INCLUDE = 1`},
	{"unpivot-string-include-hash-comment", []string{"bigquery"},
		"SELECT 1 # 'x'\nFROM T UNPIVOT 'INCLUDE' NULLS (V FOR K IN (A, B)) U WHERE include = 1",
		""},
	{"unpivot-string-include-trailing-hash-comment", []string{"bigquery"},
		"SELECT 1 FROM T UNPIVOT 'INCLUDE' NULLS (V FOR K IN (A, B)) U WHERE include = 1 # 'x'",
		""},
	{"ordinality-string-nested-comment", []string{"postgresql", "postgres"},
		"SELECT 1 /* /* */ 'x' */ FROM F() WITH 'ORDINALITY' AS X(A, ordinality)",
		""},
	{"ordinality-string", []string{"postgresql"},
		"SELECT 1 FROM F() WITH 'ORDINALITY' AS X(A, ordinality)",
		"SELECT 1 FROM F() WITH ORDINALITY AS X(A, ordinality)"},
	// MySQL/MariaDB ODBC escapes: the renderer writes the kind in lower case.
	{"odbc-escape-date", []string{"mysql", "mariadb", "MySQL"},
		"SELECT {D '2020-01-01'}, d FROM T",
		"SELECT {d '2020-01-01'}, D FROM T"},
	{"odbc-escape-time", []string{"mysql", "mariadb"},
		"SELECT {T '10:00:00'} FROM t",
		"SELECT {t '10:00:00'} FROM T"},
	{"odbc-escape-timestamp", []string{"mysql", "mariadb"},
		"SELECT {TS '2020-01-01 10:00:00'} FROM T",
		"SELECT {ts '2020-01-01 10:00:00'} FROM T"},
	{"odbc-escape-function", []string{"mysql", "mariadb"},
		"SELECT {FN UCASE(A)} FROM T",
		"SELECT {fn UCASE(A)} FROM T"},
	{"odbc-escape-now", []string{"mysql", "mariadb"},
		"SELECT {FN NOW()}",
		"SELECT {fn NOW()}"},
	// Placeholders the tokenizer builds from quoted text, valued "@ s" and
	// "@!s": written back as their value they lex as other tokens.
	{"placeholder-from-quoted-text", []string{"oracle", "postgresql"},
		"SELECT @N' s'S",
		""},
	{"placeholder-from-quoted-text-bang", []string{"oracle", "postgresql", "mysql"},
		"SELECT @N'!s'S",
		""},
	{"table-function-dblink", []string{"oracle"},
		"SELECT * FROM A@A() CROSS JOIN b@a",
		"SELECT * FROM A() CROSS JOIN b@a"},
	{"match-recognize-dropped-text", []string{"oracle"},
		"SELECT * FROM t MATCH_RECOGNIZE (ORDER BY b AFTER MATCH SKIP TO FIRST x x AS b > 0 PATTERN (x+) DEFINE) WHERE X = 1",
		""},
}

// TestFormat_SourceCaseOrder checks that the gate does not certify a parse
// whose output moves, adds or drops a word relative to the source: in every
// format mode, the output with the gate (spellgate.Normal) equals the output
// with RestoreSourceCase always run (spellgate.ForceRestore). Each input
// must parse and must not certify in any mode, and its canonical form must
// certify in the library default mode. It is fast and runs under -short and -race.
func TestFormat_SourceCaseOrder(t *testing.T) {
	modes := sourceCaseModes()
	for _, c := range sourceCaseOrderCases {
		for _, d := range c.dialects {
			label := d
			if label == "" {
				label = "none"
			}
			t.Run(c.name+"/"+label, func(t *testing.T) {
				for _, sql := range []string{c.sql, c.canonical} {
					if sql == "" {
						continue
					}
					for _, mode := range modes {
						want, wantErr := formatIn(spellgate.ForceRestore, mode, sql, d)
						got, gotErr := formatIn(spellgate.Normal, mode, sql, d)
						if errString(gotErr) != errString(wantErr) || got != want {
							t.Errorf("%s: gate output differs from ForceRestore\ninput:  %s\ngate:   %q (%v)\nforce:  %q (%v)",
								mode.name, sql, got, gotErr, want, wantErr)
						}
					}
				}
				for _, mode := range modes {
					_, ok, err := formatCertified(mode, c.sql, d)
					if err != nil {
						t.Fatalf("input does not format: %v\n%s", err, c.sql)
					}
					if ok {
						t.Errorf("%s: input certifies: the parse must be tainted\n%s", mode.name, c.sql)
					}
				}
				if c.canonical == "" {
					return
				}
				if _, ok, err := formatCertified(modes[0], c.canonical, d); err != nil || !ok {
					t.Errorf("canonical form does not certify (err %v): the taint is too broad\n%s", err, c.canonical)
				}
			})
		}
	}
}
