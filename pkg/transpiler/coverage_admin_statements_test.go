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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func assertAdministrativeRefusal(t *testing.T, from keywords.SQLDialect, sql, kind string, targets ...keywords.SQLDialect) {
	t.Helper()
	for _, to := range targets {
		out, err := Transpile(sql, from, to)
		var unsupported *UnsupportedConstructError
		if out != "" || !errors.As(err, &unsupported) || unsupported.Construct != kind {
			t.Errorf("%s to %s for %q = %q, %v; want refusal of %s", from, to, sql, out, err, kind)
		}
	}
}

func TestSQLServerAdministrativeRefusal(t *testing.T) {
	assertAdministrativeRefusal(t, dSQLServer, "ALTER QUEUE q WITH STATUS = ON", "ALTER QUEUE", dPostgres, dBigQuery, dRedshift, dGeneric)
}

func TestRedshiftAdministrativeRefusal(t *testing.T) {
	assertAdministrativeRefusal(t, dRedshift, "ALTER IDENTITY PROVIDER p DISABLE", "ALTER IDENTITY PROVIDER", dPostgres, dBigQuery, dGeneric)
	assertAdministrativeRefusal(t, dRedshift, "REFRESH MATERIALIZED VIEW v CASCADE", "REFRESH MATERIALIZED VIEW CASCADE", dPostgres, dSnowflake, dGeneric)
	assertAdministrativeRefusal(t, dRedshift, "DROP DATASHARE IF EXISTS d", "DROP DATASHARE IF EXISTS", dPostgres, dGeneric)
	assertAdministrativeRefusal(t, dRedshift, "DESC DATASHARE d", "DESC DATASHARE", dPostgres, dGeneric)
	if out, err := Transpile("ALTER GROUP g ADD USER u", dRedshift, dPostgres); err != nil || out != "ALTER GROUP g ADD USER u" {
		t.Errorf("shared ALTER GROUP -> %q, %v", out, err)
	}
}

func TestPostgreSQLAdministrativeRefusal(t *testing.T) {
	assertAdministrativeRefusal(t, dPostgres, "DROP OWNED BY u", "DROP OWNED", dRedshift, dSQLServer, dGeneric)
	assertAdministrativeRefusal(t, dPostgres, "ALTER PUBLICATION p ADD TABLE t", "ALTER PUBLICATION", dRedshift, dSnowflake, dGeneric)
	assertAdministrativeRefusal(t, dPostgres, "DECLARE c CURSOR WITH HOLD FOR SELECT 1", "DECLARE", dRedshift, dSQLite)
}
