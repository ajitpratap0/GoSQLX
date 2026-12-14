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

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileTableValueConstructors pins the follow-up to #1041 for VALUES
// used as a query. MariaDB 11.8 runs VALUES (1), (2) in every query position
// (stand-alone, parenthesized, derived table, CTE, set operand, IN / ANY /
// EXISTS and scalar subqueries); MySQL 8.4 runs the same with each row
// written ROW(...). The rows are the same, so the two spellings translate
// into each other, and IN (VALUES ...) from other sources is no longer
// refused for either engine. Each output was run on the live target.
func TestTranspileTableValueConstructors(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"SELECT 1 IN (VALUES (1),(2))", mar, my, "SELECT 1 IN (VALUES ROW(1), ROW(2))"},
		{"SELECT 1 IN (VALUES ROW(1), ROW(2))", my, mar, "SELECT 1 IN (VALUES (1), (2))"},
		{"SELECT 1 = ANY (VALUES ROW(1), ROW(2))", my, mar, "SELECT 1 = ANY (VALUES (1), (2))"},
		{"VALUES ROW(1, 'a'), ROW(2, 'b')", my, mar, "VALUES (1, 'a'), (2, 'b')"},
		{"VALUES ROW(1, 'a'), ROW(2, 'b')", my, pg, "VALUES (1, 'a'), (2, 'b')"},
		{"SELECT * FROM (VALUES ROW(1, 2), ROW(3, 4)) AS x (a, b)", my, mar, "SELECT * FROM (VALUES (1, 2), (3, 4)) x(a, b)"},
		{"WITH c (v) AS (VALUES ROW(1), ROW(2)) SELECT v FROM c", my, mar, "WITH c (v) AS (VALUES (1), (2)) SELECT v FROM c"},
		{"SELECT 1 UNION VALUES ROW(2)", my, mar, "SELECT 1 UNION VALUES (2)"},
		{"INSERT INTO t VALUES ROW(1, 2), ROW(3, 4)", my, mar, "INSERT INTO t VALUES (1, 2), (3, 4)"},
		{"INSERT INTO t VALUES ROW(1, 2), ROW(3, 4)", my, pg, "INSERT INTO t VALUES (1, 2), (3, 4)"},
		// Scalar subqueries: MariaDB and MySQL read (VALUES ...) as a
		// one-row query outside ON DUPLICATE KEY UPDATE.
		{"SELECT (VALUES (1))", mar, my, "SELECT (VALUES ROW(1))"},
		{"SELECT (VALUES ROW(1))", my, mar, "SELECT (VALUES (1))"},
		{"SELECT 1 + (VALUES (1))", mar, my, "SELECT 1 + (VALUES ROW(1))"},
		// Parenthesized stand-alone VALUES.
		{"(VALUES (1), (2))", mar, my, "VALUES ROW(1), ROW(2)"},
		{"(VALUES ROW(1), ROW(2))", my, mar, "VALUES (1), (2)"},
		{"(VALUES (1), (2)) ORDER BY 1", mar, pg, "VALUES (1), (2) ORDER BY 1"},
		// IN (VALUES ...) from another source: both engines run it.
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, mar, "SELECT c FROM t WHERE c IN (VALUES (1), (2))"},
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, my, "SELECT c FROM t WHERE c IN (VALUES ROW(1), ROW(2))"},
		{"SELECT c FROM t WHERE c NOT IN (VALUES (1), (2))", sl, mar, "SELECT c FROM t WHERE c NOT IN (VALUES (1), (2))"},
		// VALUES(col) in ON DUPLICATE KEY UPDATE stays the function that
		// names the new row, parenthesized or not.
		{"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))", mar, my,
			"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))"},
		{"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))", my, mar,
			"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))"},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s %q: got %q, %v; want %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
	}
}

// TestTranspileRefusesMeaninglessValuesCall pins the refusal of a call named
// VALUES from a source without that function. Oracle and SQL Server read
// x IN (VALUES (1), (2)) as the call VALUES(1) and the value (2) because
// their engines have no table value constructor there (Oracle 23ai:
// ORA-63813; SQL Server: incorrect syntax near VALUES). The output used to
// copy the call, which SQL Server rejects.
func TestTranspileRefusesMeaninglessValuesCall(t *testing.T) {
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT a FROM t WHERE a IN (VALUES (1),(2))", ora, ms},
		{"SELECT a FROM t WHERE a IN (VALUES (1),(2))", ora, pg},
		{"SELECT a FROM t WHERE a IN (VALUES (1),(2))", ms, pg},
		{"SELECT a FROM t WHERE a IN (VALUES (1),(2))", ms, ora},
	} {
		out, err := Transpile(tc.sql, tc.from, tc.to)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) || uc.Target != tc.to || !strings.Contains(uc.Construct, "VALUES") || uc.Pos.Column != 29 {
			t.Errorf("%s -> %s %q: got %q, %v; want a VALUES(...) refusal at column 29", tc.from, tc.to, tc.sql, out, err)
		}
	}
	// MySQL and MariaDB have the function.
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = VALUES(b)", my, mar,
			"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = VALUES(b)"},
	} {
		if got, err := Transpile(tc.sql, tc.from, tc.to); err != nil || got != tc.want {
			t.Errorf("%s -> %s %q: got %q, %v; want %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
	}
}

// TestTranspileRefusesValuesQueryPositions pins the VALUES query positions a
// target rejects. Writing MySQL's ROW(...) rows plainly makes every MySQL
// VALUES query reach the other targets, so the position is checked before
// the rows are copied:
//
//   - SQL Server takes a table value constructor only as a derived table
//     with named columns (FROM / MERGE USING) or as the INSERT rows; Oracle
//     19c has none, and 23ai only in FROM (IN (VALUES ...) is ORA-63813).
//   - ClickHouse 26.11 rejects a VALUES statement and a VALUES set operand
//     (Code 62), and runs scalar, IN / ANY, CTE and derived-table VALUES.
//     (EXISTS (VALUES ...), which it also rejects, already fails the
//     re-parse with the ClickHouse and SQL Server parsers.)
//   - MySQL's function VALUES(col) names the new row only in ON DUPLICATE
//     KEY UPDATE and returns NULL elsewhere; no other engine has it.
func TestTranspileRefusesValuesQueryPositions(t *testing.T) {
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT (VALUES ROW(1))", my, ms},
		{"SELECT (VALUES ROW(1))", my, ora},
		{"SELECT (VALUES (1))", mar, ms},
		{"SELECT 1 = ANY (VALUES (1))", mar, ora},
		{"VALUES ROW(1), ROW(2)", my, ms},
		{"VALUES ROW(1), ROW(2)", my, ora},
		{"VALUES ROW(1), ROW(2)", my, ch},
		{"VALUES (1), (2)", pg, ms},
		{"VALUES (1), (2)", pg, ora},
		{"VALUES (1), (2)", sl, ch},
		{"(VALUES (1), (2)) ORDER BY 1", mar, ms},
		{"WITH c (v) AS (VALUES ROW(1)) SELECT v FROM c", my, ms},
		{"WITH c (v) AS (VALUES (1)) SELECT v FROM c", pg, ora},
		{"SELECT 1 UNION VALUES ROW(2)", my, ms},
		{"SELECT 1 UNION VALUES ROW(2)", my, ora},
		{"SELECT 1 UNION ALL VALUES (2)", pg, ch},
		{"SELECT * FROM (VALUES (1) UNION ALL VALUES (2)) AS x (a)", pg, ch},
		// SQL Server names every column of a derived table (Msg 8155).
		{"SELECT * FROM (VALUES ROW(1, 2)) AS x", my, ms},
		{"SELECT * FROM (VALUES (1, 2)) AS x", pg, ms},
	} {
		wantRefusal(t, tc.sql, tc.from, tc.to, "VALUES")
	}
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT VALUES(a) FROM t", my, pg},
		{"SELECT (VALUES(1))", my, ms},
		{"SELECT VALUES(a) FROM t", mar, ora},
		{"SELECT VALUES(a) FROM t", mar, ch},
	} {
		wantRefusal(t, tc.sql, tc.from, tc.to, "VALUES(")
	}
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"SELECT * FROM (VALUES ROW(1, 2)) AS x (a, b)", my, ms, "SELECT * FROM (VALUES (1, 2)) x(a, b)"},
		{"SELECT * FROM (VALUES ROW(1, 2)) AS x (a, b)", my, ora, "SELECT * FROM (VALUES (1, 2)) x(a, b)"},
		{"SELECT * FROM (VALUES (1, 2)) AS x", pg, ora, "SELECT * FROM (VALUES (1, 2)) x"},
		{"SELECT (VALUES (1))", mar, ch, "SELECT (VALUES (1))"},
		{"SELECT 1 = ANY (VALUES (1))", mar, ch, "SELECT 1 = ANY (VALUES (1))"},
		{"WITH c (v) AS (VALUES ROW(1)) SELECT v FROM c", my, ch, "WITH c (v) AS (VALUES (1)) SELECT v FROM c"},
		{"SELECT * FROM (VALUES ROW(1, 2)) AS x (a, b)", my, ch, "SELECT * FROM (VALUES (1, 2)) x(a, b)"},
		{"SELECT 1 UNION VALUES ROW(2)", my, sl, "SELECT 1 UNION VALUES (2)"},
		{"WITH c (v) AS (VALUES ROW(1)) SELECT v FROM c", my, pg, "WITH c (v) AS (VALUES (1)) SELECT v FROM c"},
		{"SELECT VALUES(a) FROM t", my, mar, "SELECT VALUES(a) FROM t"},
		{"VALUES (1), (2)", pg, sf, "VALUES (1), (2)"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}
