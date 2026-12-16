// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// MariaDB and Redshift LAG and LEAD take no default value (third argument).
// Checked on MariaDB 11.8: LAG(a, 1, 0) and LEAD(a, 1, NULL) are ER 1064;
// Redshift's reference gives LAG (value_expr [, offset]). A NULL default is
// what the call returns past the window edge anyway and is dropped; any other
// default is refused, since COALESCE(LAG(v, 1), d) also replaces a NULL the
// row read holds.
func TestTranspileLagLeadDefault(t *testing.T) {
	tests := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string // the output; empty when refusal is set
		refusal  string
	}{
		{"pg lag zero to mariadb", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", pg, mar, "", "LAG() with a default value"},
		{"mysql lead string to mariadb", "SELECT LEAD(a, 2, 'x') OVER (PARTITION BY c ORDER BY b) FROM t", my, mar, "", "LEAD() with a default value"},
		{"lag column default to mariadb", "SELECT LAG(a, 1, b) OVER (ORDER BY b) FROM t", my, mar, "", "LAG() with a default value"},
		{"lag in subquery to mariadb", "SELECT * FROM (SELECT LAG(a, 1, 0) OVER (ORDER BY b) AS p FROM t) s", my, mar, "", "LAG() with a default value"},
		{"lag in order by to mariadb", "SELECT a FROM t ORDER BY LAG(a, 1, -1) OVER (ORDER BY b)", my, mar, "", "LAG() with a default value"},
		{"lag in arithmetic to mariadb", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) + 1 FROM t", my, mar, "", "LAG() with a default value"},
		{"lead in case to mariadb", "SELECT CASE WHEN a > 0 THEN LEAD(a, 1, 0) OVER (ORDER BY b) END FROM t", my, mar, "", "LEAD() with a default value"},
		// Only a NULL literal is dropped; a typed NULL is refused.
		{"cast null default to mariadb", "SELECT LAG(a, 1, CAST(NULL AS INT)) OVER (ORDER BY b) FROM t", pg, mar, "", "LAG() with a default value"},
		{"oracle lag to redshift", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ora, rs, "", "LAG() with a default value"},
		{"pg lead to redshift", "SELECT LEAD(a, 1, 0) OVER (ORDER BY b) FROM t", pg, rs, "", "LEAD() with a default value"},
		{"null default dropped for mariadb", "SELECT LEAD(a, 2, NULL) OVER (ORDER BY b), LAG(a) OVER (ORDER BY b) FROM t", my, mar,
			"SELECT LEAD(a, 2) OVER (ORDER BY b), LAG(a) OVER (ORDER BY b) FROM t", ""},
		{"null default dropped for redshift", "SELECT LAG(a, 1, NULL) OVER (ORDER BY b) FROM t", pg, rs,
			"SELECT LAG(a, 1) OVER (ORDER BY b) FROM t", ""},
		// ClickHouse requires the default (clickHouseLagLeadStep); NULL then
		// means the same as no default on MariaDB.
		{"clickhouse null default to mariadb", "SELECT lag(a, 1, NULL) OVER (ORDER BY b) FROM t", ch, mar,
			"SELECT lag(a, 1) OVER (ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t", ""},
		{"clickhouse zero default to mariadb", "SELECT lag(a, 1, 0) OVER (ORDER BY b) FROM t", ch, mar, "", "LAG() with a default value"},
		// Without a default, and for the targets that take one, nothing changes.
		{"no default to mariadb", "SELECT LAG(a) OVER (ORDER BY b), LEAD(a, 2) OVER (ORDER BY b) FROM t", my, mar,
			"SELECT LAG(a) OVER (ORDER BY b), LEAD(a, 2) OVER (ORDER BY b) FROM t", ""},
		{"same dialect mariadb", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", mar, mar, "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ""},
		{"mariadb to mysql", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", mar, my, "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ""},
		{"pg to snowflake", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", pg, sf, "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ""},
		{"pg to clickhouse", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", pg, ch, "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ""},
		// A delimited name may be a user-defined function and is copied.
		{"quoted lag name to mariadb", `SELECT "LAG"(a, 1, NULL) OVER (ORDER BY b) FROM t`, pg, mar,
			"SELECT `LAG`(a, 1, NULL) OVER (ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t", ""},
		{"pg to generic", "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", pg, gen, "SELECT LAG(a, 1, 0) OVER (ORDER BY b) FROM t", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.refusal == "" {
				wantTranspiled(t, tt.sql, tt.from, tt.to, tt.want)
				return
			}
			uc := wantRefusal(t, tt.sql, tt.from, tt.to, tt.refusal)
			if uc != nil && !strings.Contains(uc.Error(), "COALESCE") {
				t.Errorf("refusal %q does not explain why COALESCE is not used", uc.Error())
			}
		})
	}
}

// Oracle ALTER VIEW actions that only Oracle has, and ALTER MATERIALIZED VIEW
// ... COMPILE, were copied to the other targets (MariaDB 11.8 rejects ALTER
// VIEW v COMPILE with ER 1064); they are refused for every target but Oracle
// and generic. Parsing is unchanged, and other ALTER VIEW forms are copied
// as before.
func TestTranspileOracleAlterView(t *testing.T) {
	refused := []struct {
		sql, construct string
	}{
		{"ALTER VIEW v COMPILE", "Oracle ALTER VIEW ... COMPILE"},
		{"ALTER VIEW s.v COMPILE", "Oracle ALTER VIEW ... COMPILE"},
		{`ALTER VIEW "S"."V" COMPILE`, "Oracle ALTER VIEW ... COMPILE"},
		{`ALTER VIEW "my view" COMPILE`, "Oracle ALTER VIEW ... COMPILE"},
		{`ALTER VIEW hr."my view" READ ONLY`, "Oracle ALTER VIEW ... READ ONLY"},
		{"alter view v compile", "Oracle ALTER VIEW ... COMPILE"},
		{"ALTER VIEW v READ ONLY", "Oracle ALTER VIEW ... READ ONLY"},
		{"ALTER VIEW v READ WRITE", "Oracle ALTER VIEW ... READ WRITE"},
		{"ALTER VIEW v EDITIONABLE", "Oracle ALTER VIEW ... EDITIONABLE"},
		{"ALTER VIEW v NONEDITIONABLE", "Oracle ALTER VIEW ... NONEDITIONABLE"},
		{"ALTER VIEW v ADD CONSTRAINT c PRIMARY KEY (a) DISABLE NOVALIDATE", "Oracle ALTER VIEW ... ADD constraint"},
		{"ALTER VIEW v ADD UNIQUE (a) DISABLE NOVALIDATE", "Oracle ALTER VIEW ... ADD constraint"},
		{"ALTER VIEW v MODIFY CONSTRAINT c RELY", "Oracle ALTER VIEW ... MODIFY CONSTRAINT"},
		{"ALTER VIEW v DROP CONSTRAINT c", "Oracle ALTER VIEW ... DROP CONSTRAINT"},
		{"ALTER VIEW v DROP PRIMARY KEY", "Oracle ALTER VIEW ... DROP PRIMARY KEY"},
		{"ALTER VIEW v DROP UNIQUE (a)", "Oracle ALTER VIEW ... DROP UNIQUE"},
		{"ALTER MATERIALIZED VIEW mv COMPILE", "Oracle ALTER MATERIALIZED VIEW ... COMPILE"},
		{"ALTER MATERIALIZED VIEW s.mv COMPILE", "Oracle ALTER MATERIALIZED VIEW ... COMPILE"},
	}
	targets := []keywords.SQLDialect{pg, my, mar, ms, sl, sf, bq, rs, ch}
	for _, tt := range refused {
		for _, to := range targets {
			uc := wantRefusal(t, tt.sql, ora, to, tt.construct)
			if uc != nil && (uc.Pos.Line != 1 || uc.Pos.Column != 1 || uc.Hint == "") {
				t.Errorf("%s -> %s: position %v hint %q; want line 1 column 1 and a hint", tt.sql, to, uc.Pos, uc.Hint)
			}
		}
		// Kept as written for Oracle itself and for a generic target.
		wantTranspiled(t, tt.sql, ora, ora, tt.sql)
		wantTranspiled(t, tt.sql, ora, gen, tt.sql)
	}

	// Other ALTER VIEW forms, and the same words from another source, are
	// left as on main.
	kept := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"ALTER VIEW v RENAME TO w", ora, pg},
		{"ALTER VIEW v AS SELECT 1", ora, my},
		{"ALTER VIEW v OWNER TO bob", pg, pg},
		{"ALTER VIEW v COMPILE", pg, pg},
		{"ALTER MATERIALIZED VIEW mv RENAME TO w", ora, pg},
	}
	for _, tt := range kept {
		wantTranspiled(t, tt.sql, tt.from, tt.to, tt.sql)
	}
}

func TestOracleAlterViewAction(t *testing.T) {
	tests := []struct {
		words []string
		want  string
	}{
		{nil, ""},
		{[]string{"ALTER", "VIEW", "V"}, ""},
		{[]string{"ALTER", "VIEW", "V", "READ"}, ""},
		{[]string{"ALTER", "VIEW", "V", "ADD", "ROW"}, ""},
		{[]string{"ALTER", "VIEW", "V", "MODIFY", "COLUMN"}, ""},
		{[]string{"ALTER", "VIEW", "V", "DROP", "ROW"}, ""},
		{[]string{"ALTER", "VIEW", "V", "ADD", "FOREIGN", "KEY"}, "ADD constraint"},
	}
	for _, tt := range tests {
		if got := oracleAlterViewAction(tt.words, 3); got != tt.want {
			t.Errorf("oracleAlterViewAction(%q) = %q; want %q", tt.words, got, tt.want)
		}
	}
}
