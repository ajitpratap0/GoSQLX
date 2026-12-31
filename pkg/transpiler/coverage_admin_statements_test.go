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
