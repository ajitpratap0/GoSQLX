// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestLegacyNameSpellings(t *testing.T) {
	// Stored on bb26b4fd, before the formatter learned these spellings.
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectDuckDB, `SELECT * FROM (a JOIN b ON a.id=b.id) AS "format"`, "a38f0085d343231f656c4473e13fc14cae67ccc56400b28f0db7d40b764f3770"},
		{keywords.DialectClickHouse, "SELECT sum(distinct) FROM t", "fe6f317bedff24af07760e84258844e17ab06be5b8e20ccc978698e515ad6eaa"},
		{keywords.DialectClickHouse, "SELECT trim(distinct) FROM t", "d32ab047600b28904a7c039eedb519bce0fc0b60bd263c7370a137c522bb20c9"},
		{keywords.DialectClickHouse, "SELECT * REPLACE (a AS b) EXCEPT (b) FROM t", "477e2545b80478aeeb65f9c95865008f59d061713130b6645d81160c3dcdb2da"},
		{keywords.DialectSnowflake, "SELECT $1 FROM @stage/in/ s", "e53b69275e2121021547bc4771495dc545e67defea1f58940bcef143d7d0b104"},
	} {
		got, err := fingerprint.FingerprintWithOptions(tc.sql, fingerprint.Options{Dialect: tc.dialect, Mode: fingerprint.ModeLegacy})
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v, want %q", tc.sql, got, err, tc.want)
		}
	}
}
