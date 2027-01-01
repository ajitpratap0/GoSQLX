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

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ClickHouse applies the modifiers of a wildcard in the order written, so
// another order returns other columns or values.
func TestClickHouseWildcardModifierOrder(t *testing.T) {
	opts := gosqlx.DefaultFormatOptions()
	for _, sql := range []string{
		"SELECT * APPLY (sum) REPLACE (1 AS a)",
		"SELECT * REPLACE (a + 1 AS b) EXCEPT (b) APPLY negate",
		"SELECT * REPLACE (a + 1 AS a) REPLACE (a + 1 AS a)",
		"SELECT * EXCEPT (a) ILIKE 'x%'",
		"SELECT * EXCEPT ('a') EXCEPT ('b')",
		"SELECT * EXCEPT STRICT (a) EXCEPT (b)",
		"SELECT COLUMNS('a') APPLY (sum) EXCEPT (b) APPLY f",
		"SELECT * ILIKE 'x%' EXCEPT ('a') EXCEPT (b) REPLACE (1 AS a) APPLY f APPLY (g)",
		"CREATE TABLE t (check UInt32, a Int8)",
		// Bare, two of these names are numbers and the other is rejected.
		"SELECT \"Inf\", `NaN`, t.`inf`, inf, -nan, \"é\" FROM `é`",
		"CREATE TABLE t (a Int8, check Array(UInt8) DEFAULT [])",
		"CREATE TABLE t (a Int8, CHECK a > 0, CHECK (a < 9))",
		"CREATE TABLE t (a Int8, CONSTRAINT c CHECK a > 0)",
	} {
		got, err := gosqlx.FormatWithDialect(sql, opts, keywords.DialectClickHouse)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		flat := strings.NewReplacer("( ", "(", " )", ")").Replace(strings.Join(strings.Fields(got), " "))
		if flat != sql {
			t.Errorf("format changed the statement\n in: %s\nout: %s", sql, flat)
		}
		again, err := gosqlx.FormatWithDialect(got, opts, keywords.DialectClickHouse)
		if err != nil || again != got {
			t.Errorf("%s: second format gives %q, %v", sql, again, err)
		}
	}

	// Lists that mean the same as one list stay one node.
	tree, err := gosqlx.ParseWithDialect("SELECT * EXCEPT a EXCEPT (b, c) REPLACE (1 AS d) APPLY f", keywords.DialectClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T", tree.Statements[0])
	}
	star, ok := sel.Columns[0].(*ast.StarExpression)
	if !ok || len(star.Exclude) != 3 || len(star.Replace) != 1 || len(star.Apply) != 1 {
		t.Fatalf("got %#v", sel.Columns[0])
	}
	if _, ok := star.Star.(*ast.Identifier); !ok {
		t.Errorf("wildcard is %T, want *ast.Identifier", star.Star)
	}

	// The other dialects fix the order, so the stages are not copied there.
	for _, to := range []keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectDuckDB} {
		if out, err := gosqlx.Transpile("SELECT * REPLACE (1 AS a) EXCEPT (a) FROM t", keywords.DialectClickHouse, to); err == nil {
			t.Errorf("to %s: got %q, want a refusal", to, out)
		}
	}

	// A hostile chain of stages is an error, not a stack overflow.
	deep := "SELECT *" + strings.Repeat(" REPLACE (1 AS a)", 200_000)
	if _, err := gosqlx.ParseWithDialect(deep, keywords.DialectClickHouse); err == nil {
		t.Error("200,000 wildcard stages: want an error")
	}
	if _, err := gosqlx.ParseWithDialect("CREATE TABLE t (check Array(Int8", keywords.DialectClickHouse); err == nil {
		t.Error("unclosed column type: want an error")
	}
}
