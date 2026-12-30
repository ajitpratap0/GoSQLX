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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// MySQL and MariaDB have no dollar-quoted string values: $$x$$ was read as the
// string x, and $$binary$$ 'x' as BINARY 'x'.
func TestMySQLDollarQuoteIsNotAString(t *testing.T) {
	for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
		for _, sql := range []string{"SELECT $$abc$$", "SELECT $$binary$$ 'x'", "SELECT $tag$a$tag$ FROM t", "SELECT 1 WHERE a = $$b$$"} {
			if _, err := gosqlx.ParseWithDialect(sql, d); err == nil {
				t.Errorf("%s: %s parsed", d, sql)
			}
		}
		for _, sql := range []string{"SELECT '$$abc$$'", "SELECT `$$abc$$` FROM t", "SELECT BINARY 'x'", "CREATE FUNCTION f() RETURNS INT LANGUAGE JAVASCRIPT AS $$ return 1 $$"} {
			if _, err := gosqlx.ParseWithDialect(sql, d); err != nil {
				t.Errorf("%s: %s: %v", d, sql, err)
			}
		}
	}
	if _, err := gosqlx.ParseWithDialect("SELECT $$abc$$", "postgresql"); err != nil {
		t.Error(err)
	}
}
