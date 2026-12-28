// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"
)

func TestSQLiteOrderAlias(t *testing.T) {
	const source = `SELECT x AS "A", IIF(a < 0, NULL, a) FROM t ORDER BY `
	const target = `SELECT x AS A, CASE WHEN a < 0 THEN NULL ELSE a END FROM t ORDER BY `
	for _, tc := range []struct{ name, sql, want string }{
		{"alias collides with CASE name", source + `"A"`, target + `1 NULLS FIRST`},
		{"qualified input", source + `t.a`, target + `t.a NULLS FIRST`},
		{"qualified quoted input", source + `t."A"`, target + `t.A NULLS FIRST`},
		{"parenthesized key and tie breaker", source + `("A") DESC NULLS FIRST, t.a`, target + `1 DESC NULLS FIRST, t.a NULLS FIRST`},
		{"different case and position", `SELECT id, x AS "MiXeD" FROM t ORDER BY "Mixed" DESC, id`,
			`SELECT id, x AS MiXeD FROM t ORDER BY 2 DESC NULLS LAST, id NULLS FIRST`},
		{"lowercase reference still binds", `SELECT x AS "A" FROM t ORDER BY "a"`,
			`SELECT x AS A FROM t ORDER BY "a" NULLS FIRST`},
		{"lowercase alias", `SELECT x AS "a" FROM t ORDER BY "A"`,
			`SELECT x AS a FROM t ORDER BY 1 NULLS FIRST`},
		{"required quote and different case", `SELECT x AS "A b" FROM t ORDER BY "a B"`,
			`SELECT x AS "A b" FROM t ORDER BY 1 NULLS FIRST`},
		{"distinct non-ASCII names", `SELECT x AS "Å" FROM t ORDER BY "å"`,
			`SELECT x AS Å FROM t ORDER BY "å" NULLS FIRST`},
		{"first alias wins", `SELECT x AS "a", y AS "A" FROM t ORDER BY "A"`,
			`SELECT x AS a, y AS A FROM t ORDER BY 1 NULLS FIRST`},
		{"duplicate lowercase reference", `SELECT x AS "A", y AS "a" FROM t ORDER BY "a"`,
			`SELECT x AS A, y AS a FROM t ORDER BY 1 NULLS FIRST`},
		{"unquoted duplicate aliases", `SELECT x AS a, y AS A FROM t ORDER BY a`,
			`SELECT x AS a, y AS A FROM t ORDER BY 1 NULLS FIRST`},
		{"direct column before alias", `SELECT a, x AS "A" FROM t ORDER BY "a"`,
			`SELECT a, x AS A FROM t ORDER BY 2 NULLS FIRST`},
		{"direct column after alias", `SELECT x AS "A", a FROM t ORDER BY a`,
			`SELECT x AS A, a FROM t ORDER BY 1 NULLS FIRST`},
		{"qualified column before alias", `SELECT t.a, x AS "A" FROM t ORDER BY a`,
			`SELECT t.a, x AS A FROM t ORDER BY 2 NULLS FIRST`},
		{"qualified column after alias", `SELECT x AS "A", t.a FROM t ORDER BY "a"`,
			`SELECT x AS A, t.a FROM t ORDER BY 1 NULLS FIRST`},
		{"qualified input bypasses duplicate outputs", `SELECT t.a, x AS "A" FROM t ORDER BY t.a`,
			`SELECT t.a, x AS A FROM t ORDER BY t.a NULLS FIRST`},
		{"renamed input is no longer a duplicate", `SELECT t.a AS b, x AS "A" FROM t ORDER BY a`,
			`SELECT t.a AS b, x AS A FROM t ORDER BY a NULLS FIRST`},
		{"no explicit alias", `SELECT a, t.a FROM t ORDER BY a`,
			`SELECT a, t.a FROM t ORDER BY a NULLS FIRST`},
		{"star follows alias", `SELECT x AS "A", t.* FROM t ORDER BY "A"`,
			`SELECT x AS A, t.* FROM t ORDER BY 1 NULLS FIRST`},
		{"star may duplicate same-case alias", `SELECT x AS a, t.* FROM t ORDER BY a`,
			`SELECT x AS a, t.* FROM t ORDER BY 1 NULLS FIRST`},
		{"qualified input with star", `SELECT t.*, x AS a FROM t ORDER BY t.a`,
			`SELECT t.*, x AS a FROM t ORDER BY t.a NULLS FIRST`},
		{"quoted star is one column", `SELECT t."*", x AS a FROM t ORDER BY a`,
			`SELECT t."*", x AS a FROM t ORDER BY a NULLS FIRST`},
		{"qualified literal star before alias", `SELECT t."*", x AS "A" FROM t ORDER BY "A"`,
			`SELECT t."*", x AS A FROM t ORDER BY 2 NULLS FIRST`},
		{"literal star has alias", `SELECT "*" AS "A", x FROM t ORDER BY "A"`,
			`SELECT "*" AS A, x FROM t ORDER BY 1 NULLS FIRST`},
		{"subquery has its own projection", `SELECT * FROM (SELECT x AS "A" FROM t ORDER BY "A" LIMIT 1) AS s`,
			`SELECT * FROM (SELECT x AS A FROM t ORDER BY 1 NULLS FIRST LIMIT 1) s`},
		{"set output uses first projection", `SELECT x AS "A", y FROM t UNION ALL SELECT x, y AS "A" FROM u ORDER BY "A"`,
			`SELECT x AS A, y FROM t UNION ALL SELECT x, y AS A FROM u ORDER BY 1 NULLS FIRST`},
		{"window key is not a select alias", `SELECT x AS "A", RANK() OVER (ORDER BY "A") FROM t ORDER BY "A"`,
			`SELECT x AS A, RANK() OVER (ORDER BY "A" NULLS FIRST) FROM t ORDER BY 1 NULLS FIRST`},
	} {
		t.Run(tc.name, func(t *testing.T) { wantTranspiled(t, tc.sql, dSQLite, dPostgres, tc.want) })
	}
	for _, key := range []string{`a`, `"a"`} {
		wantRefusal(t, source+key, dSQLite, dPostgres, "CASE output")
	}
}

func TestSQLiteOrderAliasAfterStar(t *testing.T) {
	wantRefusal(t, `SELECT t.*, x AS a FROM t ORDER BY a`, dSQLite, dPostgres, "ORDER BY alias after a wildcard")
	wantRefusal(t, `SELECT *, x AS a FROM t ORDER BY a`, dSQLite, dPostgres, "ORDER BY alias after a wildcard")
	wantRefusal(t, `SELECT "t".*, x AS "A" FROM t ORDER BY "A"`, dSQLite, dPostgres, "ORDER BY alias after a wildcard")
	out, err := Transpile(`SELECT t.*, x AS "A" FROM t ORDER BY "A"`, dSQLite, dPostgres)
	var u *UnsupportedConstructError
	if out != "" || !errors.As(err, &u) || u.Output || u.Target != dPostgres ||
		u.Construct != "ORDER BY alias after a wildcard" || u.Pos.Column != 38 || u.Hint == "" {
		t.Fatalf("got %q, %v, want a positioned wildcard refusal with no SQL", out, err)
	}
}
