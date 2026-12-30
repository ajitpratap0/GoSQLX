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

package transpiler_test

import (
	"testing"
)

// STD, STDDEV and VARIANCE are population aggregates in MySQL and MariaDB. In
// PostgreSQL and Redshift STDDEV and VARIANCE are other names for STDDEV_SAMP
// and VAR_SAMP, so a call copied unchanged returns another number without an
// error. Sources: the MySQL, MariaDB and Redshift references and the function
// descriptions in the PostgreSQL 17 catalog; no engine was run.
func TestTranspilePopulationAggregates(t *testing.T) {
	const (
		all     = "SELECT STD(a), StdDev(a), VARIANCE(a) FROM t"
		allWant = "SELECT STDDEV_POP(a), STDDEV_POP(a), VAR_POP(a) FROM t"
	)
	runGapCases(t, []gapCase{
		{name: "mysql to redshift", from: dMySQL, to: dRedshift, sql: all, want: allWant},
		{name: "mariadb to redshift", from: dMariaDB, to: dRedshift, sql: all, want: allWant},
		{name: "mysql to postgres", from: dMySQL, to: dPostgres, sql: all, want: allWant},
		{name: "mariadb to postgres", from: dMariaDB, to: dPostgres, sql: all, want: allWant},
		// One name at a time: the text check before the walk must see each.
		{name: "variance alone", from: dMySQL, to: dRedshift, sql: "SELECT VARIANCE(a) FROM t", want: "SELECT VAR_POP(a) FROM t"},
		{name: "std alone", from: dMySQL, to: dRedshift, sql: "SELECT STD(a) FROM t", want: "SELECT STDDEV_POP(a) FROM t"},
		{name: "corpus report", from: dMariaDB, to: dRedshift,
			sql:  "SELECT AVG(total), STDDEV(total), MIN(total), MAX(total) FROM orders",
			want: "SELECT AVG(total), STDDEV_POP(total), MIN(total), MAX(total) FROM orders"},

		// Every clause around the call stays.
		{name: "windows", from: dMySQL, to: dRedshift,
			sql:  "SELECT STDDEV(a) OVER (PARTITION BY b), VARIANCE(a) OVER w, STD(a) OVER () FROM t WINDOW w AS (PARTITION BY c)",
			want: "SELECT STDDEV_POP(a) OVER (PARTITION BY b), VAR_POP(a) OVER w, STDDEV_POP(a) OVER () FROM t WINDOW w AS (PARTITION BY c)"},
		{name: "nested in rewritten calls", from: dMySQL, to: dRedshift,
			sql:  "SELECT ROUND(STDDEV(a + 1), 2), IFNULL(VARIANCE(b), 0) FROM t",
			want: "SELECT ROUND(STDDEV_POP(a + 1), 2), COALESCE(VAR_POP(b), 0) FROM t"},
		{name: "having and order by", from: dMySQL, to: dRedshift,
			sql:  "CREATE VIEW v AS SELECT b, STD(a) AS s FROM t GROUP BY b HAVING STD(a) > 1 ORDER BY STD(a) DESC",
			want: "CREATE VIEW v AS SELECT b, STDDEV_POP(a) AS s FROM t GROUP BY b HAVING STDDEV_POP(a) > 1 ORDER BY STDDEV_POP(a) DESC NULLS LAST"},
		{name: "cte and set operation", from: dMySQL, to: dRedshift,
			sql:  "WITH c AS (SELECT STD(a) AS s FROM t) SELECT s FROM c UNION SELECT VARIANCE(b) FROM u",
			want: "WITH c AS (SELECT STDDEV_POP(a) AS s FROM t) SELECT s FROM c UNION SELECT VAR_POP(b) FROM u"},
		{name: "insert", from: dMariaDB, to: dRedshift,
			sql:  "INSERT INTO s (x) SELECT VARIANCE(a) FROM t WHERE a > (SELECT STDDEV(a) FROM u)",
			want: "INSERT INTO s (x) SELECT VAR_POP(a) FROM t WHERE a > (SELECT STDDEV_POP(a) FROM u)"},
		{name: "update", from: dMySQL, to: dRedshift,
			sql:  "UPDATE t SET a = (SELECT STDDEV(b) FROM u) WHERE c IN (SELECT VARIANCE(d) FROM v)",
			want: "UPDATE t SET a = (SELECT STDDEV_POP(b) FROM u) WHERE c IN (SELECT VAR_POP(d) FROM v)"},
		{name: "delete", from: dMySQL, to: dRedshift,
			sql: "DELETE FROM t WHERE a > (SELECT STD(b) FROM u)", want: "DELETE FROM t WHERE a > (SELECT STDDEV_POP(b) FROM u)"},

		// The call is found in the source by position.
		{name: "lines, tabs, wide characters and comments", from: dMySQL, to: dRedshift,
			sql:  "SELECT 'é–日本', STDDEV(a),\r\n\t/* `STD`(x) */ STD(b), '日', /* c */ VARIANCE(c)\n\nFROM t; SELECT STD(d) FROM u",
			want: "SELECT 'é–日本', STDDEV_POP(a), STDDEV_POP(b), '日', VAR_POP(c) FROM t;\nSELECT STDDEV_POP(d) FROM u"},
		{name: "byte order mark", from: dMySQL, to: dRedshift,
			sql: "\uFEFFSELECT STD(a), `STDDEV`(b),\nVARIANCE(c) FROM t", want: "SELECT STDDEV_POP(a), STDDEV(b), VAR_POP(c) FROM t"},

		// Not the built-in, or already explicit: the name stays.
		{name: "explicit population and sample", from: dMySQL, to: dRedshift,
			sql:  "SELECT STDDEV_POP(a), STDDEV_SAMP(a), VAR_POP(a), VAR_SAMP(a) FROM t",
			want: "SELECT STDDEV_POP(a), STDDEV_SAMP(a), VAR_POP(a), VAR_SAMP(a) FROM t"},
		{name: "delimited names", from: dMySQL, to: dRedshift,
			sql: "SELECT `STDDEV`(a), `std`(a), `variance`(a), STD(b) FROM t", want: "SELECT STDDEV(a), std(a), variance(a), STDDEV_POP(b) FROM t"},
		{name: "ansi delimited name", from: dMySQL, to: dRedshift,
			sql: `SELECT "STDDEV"(a) FROM t`, want: "SELECT STDDEV(a) FROM t"},
		// By default a name with anything before its parenthesis is a stored
		// function; IGNORE_SPACE makes it the aggregate. The text cannot tell.
		{name: "space before the parenthesis", from: dMySQL, to: dRedshift,
			sql: "SELECT STDDEV (a), STD\t(a), VARIANCE\n(a), STD(b) FROM t", want: "SELECT STDDEV(a), STD(a), VARIANCE(a), STDDEV_POP(b) FROM t"},
		{name: "space before the parenthesis, mariadb to postgres", from: dMariaDB, to: dPostgres,
			sql: "SELECT STDDEV (a) OVER (), VARIANCE  (a) FROM t", want: "SELECT STDDEV(a) OVER (), VARIANCE(a) FROM t"},
		{name: "comment before the parenthesis", from: dMySQL, to: dRedshift,
			sql: "SELECT STDDEV/* c */(a), VARIANCE -- c\n(a) FROM t", want: "SELECT STDDEV(a), VARIANCE(a) FROM t"},
		{name: "space after the parenthesis", from: dMySQL, to: dRedshift,
			sql: "SELECT STDDEV( a ), VARIANCE(\n a) FROM t", want: "SELECT STDDEV_POP(a), VAR_POP(a) FROM t"},
		{name: "qualified names", from: dMySQL, to: dRedshift,
			sql: "SELECT db.stddev(a), db.`std`(a), `db`.`variance`(a) FROM t", want: "SELECT db.stddev(a), db.std(a), db.variance(a) FROM t"},
		{name: "other argument counts", from: dMySQL, to: dRedshift,
			sql: "SELECT STD(a, b), STDDEV() FROM t", want: "SELECT STD(a, b), STDDEV() FROM t"},
		{name: "columns, aliases, tables and strings", from: dMySQL, to: dRedshift,
			sql: "SELECT std, stddev AS variance, 'STD(a)' FROM std", want: "SELECT std, stddev AS variance, 'STD(a)' FROM std"},

		// Only these pairs change. PostgreSQL and Redshift agree with each other.
		{name: "postgres to redshift", from: dPostgres, to: dRedshift,
			sql: "SELECT STDDEV(a), VARIANCE(a), STD(a) FROM t", want: "SELECT STDDEV(a), VARIANCE(a), STD(a) FROM t"},
		{name: "redshift to postgres", from: dRedshift, to: dPostgres,
			sql: "SELECT STDDEV(a), VARIANCE(a) FROM t", want: "SELECT STDDEV(a), VARIANCE(a) FROM t"},
		{name: "oracle to redshift", from: dOracle, to: dRedshift,
			sql: "SELECT STDDEV(a), VARIANCE(a) FROM t", want: "SELECT STDDEV(a), VARIANCE(a) FROM t"},
		{name: "mysql to mariadb", from: dMySQL, to: dMariaDB, sql: all, want: "SELECT STD(a), StdDev(a), VARIANCE(a) FROM t"},
		{name: "mysql to mysql", from: dMySQL, to: dMySQL, sql: all, want: "SELECT STD(a), StdDev(a), VARIANCE(a) FROM t"},
	})
}
