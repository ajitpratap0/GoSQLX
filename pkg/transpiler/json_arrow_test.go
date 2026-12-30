package transpiler_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// PostgreSQL takes a key after -> and ->>, MySQL a path after a column. A path
// sent to PostgreSQL names a key "$.a", so the query returned NULL.
func TestTranspileJSONArrowRightSide(t *testing.T) {
	const (
		pg = keywords.DialectPostgreSQL
		my = keywords.DialectMySQL
		sl = keywords.DialectSQLite
	)
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		expr     string
		refused  bool
	}{
		{my, pg, "d ->> '$.a'", true},
		{my, pg, "d -> '$[0]'", true},
		{sl, pg, "d ->> '$.a'", true},
		{sl, pg, "d ->> 'a'", false},
		{sl, pg, "d -> 0", false},
		{pg, my, "d ->> 'a'", true},
		{pg, my, "d -> 0", true},
		{pg, my, "d ->> k", true},
		{pg, my, "d ->> '$.a'", true},
		{sl, my, "d ->> 'a'", true},
		{sl, my, "d ->> '$.a'", false},
		{sl, my, "d -> '$.a' ->> '$.b'", true},
		{my, sl, "d ->> '$.a'", false},
		{pg, sl, "d ->> 'a'", false},
		{pg, sl, "d ->> '$.a'", true},
		{my, my, "d ->> '$.a'", false},
		{pg, pg, "d ->> '$.a'", false},
	} {
		sql := "SELECT " + tc.expr + " FROM t"
		got, err := transpiler.Transpile(sql, tc.from, tc.to)
		var refusal *transpiler.UnsupportedConstructError
		if tc.refused != errors.As(err, &refusal) || !tc.refused && (err != nil || got != sql) {
			t.Errorf("%s -> %s %q: got %q, %v; want refused = %v", tc.from, tc.to, sql, got, err, tc.refused)
		}
	}
}
