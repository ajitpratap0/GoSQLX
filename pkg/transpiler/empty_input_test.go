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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Input with no statements transpiles to "" without an error for every pair,
// as format and validate treat it (#1051).
func TestTranspileNoStatementsIsEmptyOutput(t *testing.T) {
	inputs := []string{"", "   ", "\n\t\n", "-- c", "-- c\n", "/* c */", ";", " ; ;", "/* c */ ;", "# c"}
	for _, from := range keywords.AllDialects() {
		for _, to := range keywords.AllDialects() {
			for _, sql := range inputs {
				if sql == "# c" && from != keywords.DialectMySQL && from != keywords.DialectMariaDB {
					continue // # starts a comment only in the MySQL family
				}
				out, err := Transpile(sql, from, to)
				if err != nil || out != "" {
					t.Errorf("Transpile(%q, %s, %s) = %q, %v; want \"\", nil", sql, from, to, out, err)
				}
			}
		}
	}
	// Statements and invalid SQL are unchanged.
	if out, err := Transpile("SELECT 1", keywords.DialectMySQL, keywords.DialectPostgreSQL); err != nil || out != "SELECT 1" {
		t.Errorf("SELECT 1 = %q, %v", out, err)
	}
	if _, err := Transpile("SELEC 1", keywords.DialectMySQL, keywords.DialectPostgreSQL); err == nil {
		t.Error("invalid SQL must still fail")
	}
	// An unknown dialect is still an error, even for empty input.
	if _, err := Transpile("", "klingon", keywords.DialectPostgreSQL); err == nil {
		t.Error("unknown source dialect must fail")
	}
}
