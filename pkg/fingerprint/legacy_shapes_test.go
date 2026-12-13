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

package fingerprint_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestLegacyNormalFormsKeepPre119Shapes pins that ModeLegacy, whose values
// are stored by users, keeps the normal forms of v1.18: a "::" cast after a
// JSON or containment operator wraps the whole operation, a cast after a
// prefix sign wraps the signed operand, and VALUES inside IN (...) is a
// function call. The parser's default trees changed in v1.19 (see
// parser.WithLegacyExpressionShapes); the expected strings below were
// produced by the v1.18 code. An empty want means the input is rejected.
func TestLegacyNormalFormsKeepPre119Shapes(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		dialect keywords.SQLDialect
		want    string
	}{
		{`SELECT * FROM p WHERE valid_during @> now()::timestamptz`, "postgresql", `SELECT * FROM p WHERE CAST(valid_during @> now() AS timestamptz)`},
		{`SELECT * FROM p WHERE valid_during @> now()::timestamptz`, "mysql", `SELECT * FROM p WHERE CAST(valid_during @> now() AS timestamptz)`},
		{`SELECT * FROM p WHERE valid_during @> now()::timestamptz`, "", `SELECT * FROM p WHERE CAST(valid_during @> now() AS timestamptz)`},
		{`SELECT id FROM a WHERE id IN (VALUES(1), (2))`, "postgresql", `SELECT id FROM a WHERE id IN (VALUES(?), (?))`},
		{`SELECT id FROM a WHERE id IN (VALUES(1), (2))`, "mysql", `SELECT id FROM a WHERE id IN (VALUES(?), (?))`},
		{`SELECT id FROM a WHERE id IN (VALUES(1), (2))`, "", `SELECT id FROM a WHERE id IN (VALUES(?), (?))`},
		{`SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(1, 2), (3, 4))`, "postgresql", `SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(?, ?), (?, ?))`},
		{`SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(1, 2), (3, 4))`, "mysql", `SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(?, ?), (?, ?))`},
		{`SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(1, 2), (3, 4))`, "", `SELECT (country, tier) FROM c WHERE (country, tier) IN (VALUES(?, ?), (?, ?))`},
		{`SELECT -z::int, ~a::int, a -> b::int ->> c::text, a #> b::text[] FROM t`, "postgresql", `SELECT CAST(-z AS int), CAST(~a AS int), CAST(CAST(a -> b AS int) ->> c AS text), CAST(a #> b AS text[]) FROM t`},
		{`SELECT -z::int, ~a::int, a -> b::int ->> c::text, a #> b::text[] FROM t`, "mysql", `SELECT CAST(-z AS int), CAST(~a AS int), CAST(CAST(a -> b AS int) ->> c AS text), a`},
		{`SELECT -z::int, ~a::int, a -> b::int ->> c::text, a #> b::text[] FROM t`, "", `SELECT CAST(-z AS int), CAST(~a AS int), CAST(CAST(a -> b AS int) ->> c AS text), CAST(a #> b AS text[]) FROM t`},
		{`SELECT a @> b::t::u, a @> b::t + 1, a ? b::text, x = ANY (VALUES (1)) FROM t`, "postgresql", `SELECT CAST(CAST(a @> b AS t) AS u), a @> CAST(b AS t) + ?, CAST(a ? b AS text), x = ANY (VALUES(?)) FROM t`},
		{`SELECT a @> b::t::u, a @> b::t + 1, a ? b::text, x = ANY (VALUES (1)) FROM t`, "mysql", ``},
		{`SELECT a @> b::t::u, a @> b::t + 1, a ? b::text, x = ANY (VALUES (1)) FROM t`, "", `SELECT CAST(CAST(a @> b AS t) AS u), CAST(a @> b AS t) + ?, CAST(a ? b AS text), x = ANY (VALUES(?)) FROM t`},
		{`SELECT a -> 'x'::text -> 'y' FROM t`, "postgresql", `SELECT CAST(a -> ? AS text) -> ? FROM t`},
		{`SELECT a -> 'x'::text -> 'y' FROM t`, "mysql", `SELECT CAST(a -> ? AS text) -> ? FROM t`},
		{`SELECT a -> 'x'::text -> 'y' FROM t`, "", `SELECT CAST(a -> ? AS text) -> ? FROM t`},
	} {
		got, err := fingerprint.NormalizeWithOptions(tc.sql, fingerprint.Options{Mode: fingerprint.ModeLegacy, Dialect: tc.dialect})
		if (err != nil) != (tc.want == "") {
			t.Fatalf("%q (%q): err = %v, want rejected = %v", tc.sql, tc.dialect, err, tc.want == "")
		}
		if got != tc.want {
			t.Errorf("%q (%q):\n got  %s\n want %s", tc.sql, tc.dialect, got, tc.want)
		}
	}
}
