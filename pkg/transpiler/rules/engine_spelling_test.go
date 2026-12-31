// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

const (
	refusedInterval  = "INTERVAL with an unquoted value"
	refusedDateText  = "reads the string as a date, PostgreSQL as an interval"
	refusedSubstring = "SUBSTRING(... FROM ...)"
)

// TestTranspileIntervalSpellingLimits covers the intervals parseInterval
// cannot read as one whole number and one unit (#1149). They have to be
// refused: copied, PostgreSQL and MySQL reject them or read another length.
func TestTranspileIntervalSpellingLimits(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "unit without a shared name", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL 5 MICROSECOND FROM t", refusal: refusedInterval},
		{name: "fraction", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL 1.5 DAY FROM t", refusal: refusedInterval},
		{name: "plus sign", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL +5 DAY FROM t", refusal: refusedInterval},
		{name: "negated column", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL -b DAY FROM t", refusal: refusedInterval},
		{name: "unknown unit in the string", from: dPostgres, to: dMySQL,
			sql: "SELECT a + INTERVAL '5 fortnights' FROM t", refusal: "INTERVAL string without a separate unit"},
		// A quarter is written as three months: the last value that fits, and
		// the first ones on both sides that do not.
		{name: "largest quarter", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL 3074457345618258602 QUARTER FROM t", want: "SELECT a + INTERVAL '9223372036854775806 MONTH' FROM t"},
		{name: "quarter overflow", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL 3074457345618258603 QUARTER FROM t", refusal: refusedInterval},
		{name: "negative quarter overflow", from: dMySQL, to: dPostgres,
			sql: "SELECT a + INTERVAL -3074457345618258603 QUARTER FROM t", refusal: refusedInterval},
	})
}

// TestTranspileIntervalUnitNames covers the unit names PostgreSQL reads and
// MySQL does not (#1149): each becomes MySQL's own unit.
func TestTranspileIntervalUnitNames(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "short names", from: dPostgres, to: dMySQL,
			sql:  "SELECT a + INTERVAL '2 mons' + INTERVAL '3 mins' + INTERVAL '4 secs' + INTERVAL '-5 hours' FROM t",
			want: "SELECT a + INTERVAL 2 MONTH + INTERVAL 3 MINUTE + INTERVAL 4 SECOND + INTERVAL -5 HOUR FROM t"},
	})
}

// TestTranspileBareDateTimeNames covers which calls lose their empty
// parentheses (#1149). A quoted name is a user's function, not the keyword.
func TestTranspileBareDateTimeNames(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "LOCALTIMESTAMP call", from: dMySQL, to: dPostgres,
			sql: "SELECT LOCALTIMESTAMP(), CURRENT_DATE() FROM t", want: "SELECT LOCALTIMESTAMP, CURRENT_DATE FROM t"},
		{name: "precision kept", from: dMySQL, to: dPostgres,
			sql: "SELECT CURRENT_TIMESTAMP(3) FROM t", want: "SELECT CURRENT_TIMESTAMP(3) FROM t"},
		{name: "quoted name is not the keyword", from: dMySQL, to: dPostgres,
			sql: "SELECT `CURRENT_DATE`() FROM t", want: `SELECT "CURRENT_DATE"() FROM t`},
	})
}

// TestTranspileStringDateLimits covers the strings and intervals beside which
// the date cast for PostgreSQL is not written (#1149).
func TestTranspileStringDateLimits(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "interval of a column", from: dMySQL, to: dPostgres,
			sql: "SELECT '2024-01-01' + INTERVAL b DAY FROM t", refusal: refusedInterval},
		{name: "no such day", from: dMySQL, to: dPostgres,
			sql: "SELECT '2023-02-29' + INTERVAL 1 DAY", refusal: refusedDateText},
		{name: "T between date and time", from: dMySQL, to: dPostgres,
			sql: "SELECT '2024-01-01T10:00:00' - INTERVAL 1 DAY", want: "SELECT CAST('2024-01-01T10:00:00' AS TIMESTAMP) - INTERVAL '1 DAY'"},
	})
}

// TestTranspileSubstringLimits covers the SUBSTRING ... FROM forms SQLite's
// SUBSTR does not read the same way (#1149): it counts a start below 1 from
// the end of the string, so a start or length that is not a literal is not
// known to be safe.
func TestTranspileSubstringLimits(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "start only", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FROM 1) FROM t", want: "SELECT SUBSTR(s, 1) FROM t"},
		{name: "zero length", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FROM 2 FOR 0) FROM t", want: "SELECT SUBSTR(s, 2, 0) FROM t"},
		{name: "zero start", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FROM 0) FROM t", refusal: refusedSubstring},
		{name: "column start", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FROM n) FROM t", want: "SELECT SUBSTRING(s, CASE WHEN n < 0 THEN 1 ELSE n END) FROM t"},
		{name: "column length", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FROM 2 FOR n) FROM t", refusal: refusedSubstring},
		{name: "length only", from: dPostgres, to: dSQLite,
			sql: "SELECT SUBSTRING(s FOR 3) FROM t", refusal: "SUBSTRING(... FOR ...)"},
	})
}

// SQLite trims individual characters. MySQL and MariaDB trim repeated substrings.
func TestTranspileTrimSQLite(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "both", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM 'xAx')", want: "SELECT TRIM('xAx', 'x')"},
		{name: "column cast to text", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(name AS CHAR)) FROM t", want: "SELECT TRIM(CAST(name AS CHAR), 'x') FROM t"},
		{name: "qualified column cast to text", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(LEADING 'x' FROM (CAST(t.name AS CHAR))) FROM t", want: "SELECT LTRIM((CAST(t.name AS CHAR)), 'x') FROM t"},
		{name: "leading Unicode", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(LEADING '猫' FROM '猫猫a猫')", want: "SELECT LTRIM('猫猫a猫', '猫')"},
		{name: "trailing space", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(TRAILING FROM CAST(? AS CHAR)), ?", want: "SELECT RTRIM(CAST(? AS CHAR)), ?"},
		{name: "literal cast", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM('x' FROM CAST('xax' AS CHAR))", want: "SELECT TRIM(CAST('xax' AS CHAR), 'x')"},
		{name: "null cast", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(NULL AS CHAR))", want: "SELECT TRIM(CAST(NULL AS CHAR), 'x')"},
		{name: "implicit both", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM('x' FROM NULL)", want: "SELECT TRIM(NULL, 'x')"},
		{name: "nested", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM TRIM(LEADING 'y' FROM 'yxax'))", want: "SELECT TRIM(LTRIM('yxax', 'y'), 'x')"},
		{name: "ordinary trim", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(name) FROM t", want: "SELECT TRIM(name) FROM t"},
	})
}

// The plan must leave these calls intact so the hazard pass can refuse them.
func TestTrimPlanLeavesUnsupportedCalls(t *testing.T) {
	const both = "TRIM(... BOTH ...)"
	cases := []gapCase{
		{name: "substring", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'ab' FROM 'abaab')", refusal: both},
		{name: "dynamic", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(c FROM 'xax') FROM t", refusal: "TRIM(... FROM ...)"},
		{name: "hex input", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM ((0x78)))", refusal: both},
		{name: "nested decimal", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM LTRIM(1.00))", refusal: both},
		{name: "binary input", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM X'78')", refusal: both},
		{name: "binary removal", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH X'78' FROM 'xax')", refusal: both},
		{name: "computed input", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM 1 + 2)", refusal: both},
		// MySQL and MariaDB keep a BLOB binary here; SQLite would return text,
		// which never equals a BLOB. The statement does not show the type.
		{name: "column", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM b) FROM t", refusal: both},
		{name: "qualified column", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(LEADING 'x' FROM t.b) FROM t", refusal: "TRIM(... LEADING ...)"},
		{name: "column, default space", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(TRAILING FROM b) FROM t", refusal: "TRIM(... TRAILING ...)"},
		{name: "column, implicit both", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM('x' FROM b) FROM t", refusal: "TRIM(... FROM ...)"},
		{name: "nested column", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM TRIM(b)) FROM t", refusal: both},
		{name: "bind", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM ?)", refusal: both},
		{name: "binary cast", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(b AS BINARY)) FROM t", refusal: both},
		{name: "national character cast", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(b AS NCHAR)) FROM t", refusal: both},
		{name: "cast with length", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(s AS CHAR(2))) FROM t", refusal: both},
		{name: "cast hex literal", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(0x78 AS CHAR))", refusal: both},
		{name: "cast decimal literal", from: dMySQL, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM CAST(1.00 AS CHAR))", refusal: both},
		{name: "quoted function", from: dMariaDB, to: dSQLite,
			sql: "SELECT TRIM(BOTH 'x' FROM `custom trim`(name)) FROM t", refusal: both},
	}
	for _, tc := range cases {
		t.Run("plan/"+tc.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, tc.from)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			before := tree.SQL()
			if err := rules.NewPlan(tc.from, tc.to).Run(tree.Statements[0]); err != nil {
				t.Fatal(err)
			}
			if got := tree.SQL(); got != before {
				t.Fatalf("plan changed unsupported TRIM from %q to %q", before, got)
			}
		})
	}
	runGapCases(t, cases)
}

// TestTranspileJSONAggregatesLeftAlone covers the JSON aggregate calls that are
// not renamed for PostgreSQL (#1149). The rename is known to keep the meaning
// for JSON_ARRAYAGG with one value and JSON_OBJECTAGG with two. MariaDB
// documents DISTINCT and ORDER BY for JSON_ARRAYAGG only. Any other call keeps
// its name, so PostgreSQL's error names what the source wrote.
func TestTranspileJSONAggregatesLeftAlone(t *testing.T) {
	const counts = "SELECT JSON_OBJECTAGG(k), JSON_OBJECTAGG(k, v, w), JSON_ARRAYAGG(), JSON_ARRAYAGG(a, b) FROM t"
	runGapCases(t, []gapCase{
		{name: "argument count, MySQL", from: dMySQL, to: dPostgres, sql: counts, want: counts},
		{name: "argument count, MariaDB", from: dMariaDB, to: dPostgres, sql: counts, want: counts},
		{name: "DISTINCT array, MySQL", from: dMySQL, to: dPostgres,
			sql: "SELECT JSON_ARRAYAGG(DISTINCT v) FROM t", want: "SELECT JSON_ARRAYAGG(DISTINCT v) FROM t"},
		{name: "ORDER BY array, MySQL", from: dMySQL, to: dPostgres,
			sql: "SELECT JSON_ARRAYAGG(v ORDER BY v) FROM t", want: "SELECT JSON_ARRAYAGG(v ORDER BY v NULLS FIRST) FROM t"},
		{name: "DISTINCT object, MariaDB", from: dMariaDB, to: dPostgres,
			sql: "SELECT JSON_OBJECTAGG(DISTINCT k, v) FROM t", want: "SELECT JSON_OBJECTAGG(DISTINCT k, v) FROM t"},
		{name: "ORDER BY object, MariaDB", from: dMariaDB, to: dPostgres,
			sql: "SELECT JSON_OBJECTAGG(k, v ORDER BY k) FROM t", want: "SELECT JSON_OBJECTAGG(k, v ORDER BY k NULLS FIRST) FROM t"},
	})
}

// MariaDB documents DISTINCT and ORDER BY inside JSON_ARRAYAGG, and keeps null
// elements. PostgreSQL's JSON_ARRAYAGG leaves them out unless told otherwise;
// json_agg keeps them.
func TestTranspileMariaDBOrderedJSONArray(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "ORDER BY", from: dMariaDB, to: dPostgres,
			sql: "SELECT JSON_ARRAYAGG(v ORDER BY v) FROM t", want: "SELECT JSON_AGG(v ORDER BY v NULLS FIRST) FROM t"},
		{name: "DISTINCT", from: dMariaDB, to: dPostgres,
			sql: "SELECT json_arrayagg(DISTINCT v) FROM t", want: "SELECT JSON_AGG(DISTINCT v) FROM t"},
		{name: "both", from: dMariaDB, to: dPostgres,
			sql: "SELECT JSON_ARRAYAGG(DISTINCT v ORDER BY v DESC) FROM t", want: "SELECT JSON_AGG(DISTINCT v ORDER BY v DESC NULLS LAST) FROM t"},
		{name: "same dialect", from: dMariaDB, to: dMariaDB,
			sql: "SELECT JSON_ARRAYAGG(v ORDER BY v) FROM t", want: "SELECT JSON_ARRAYAGG(v ORDER BY v) FROM t"},
	})
}
