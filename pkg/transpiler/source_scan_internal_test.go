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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The source prefilters read the whole script, so they must not run again for
// every statement of it.
func TestSourceScansDoNotGrowWithStatements(t *testing.T) {
	scanned := 0
	sourceScanned = func(n int) { scanned += n }
	defer func() { sourceScanned = nil }()

	// No statement has an operator or an engine-specific form, so both
	// substring prefilters are asked for.
	sql := strings.Repeat("SELECT a FROM t;\n", 100)
	if _, err := Transpile(sql, keywords.DialectPostgreSQL, keywords.DialectSQLite); err != nil {
		t.Fatal(err)
	}
	if scanned == 0 || scanned > 2*len(sql) {
		t.Errorf("prefilters read %d bytes of a %d byte script, want at most one read each", scanned, len(sql))
	}
}
