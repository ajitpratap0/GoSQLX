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

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspileRefusesSQLServerCLRMembers: SQL Server CLR member access
// (properties and methods of a geography, geometry, hierarchyid or other CLR
// value) and static member calls exist only in SQL Server, so every other
// target refuses them with an *UnsupportedConstructError, and SQL Server keeps
// them unchanged. SQL Server has no :: cast: it reads every name before ::
// as a type (live engine: error 243 "Type t.x is not a defined system type"
// for t.x::Foo(1) with a column t.x in scope, and for x::Foo(1)), so x::int,
// x::varchar(10) and t.x::Foo(1) are static members too and are refused
// rather than rewritten to a CAST, which has another meaning.
func TestTranspileRefusesSQLServerCLRMembers(t *testing.T) {
	sqls := []string{
		"SELECT geography::Point(47.6, -122.3, 4326).Lat",
		"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STBuffer(1).STArea()",
		"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STX",
		"SELECT @g.Lat",
		"SELECT @g.STAsText()",
		"SELECT CAST(x AS geography).Lat FROM t",
		"SELECT (geography::Point(1, 2, 4326)).Lat",
		"SELECT (t.geo).Lat FROM t",
		"SELECT dbo.MyType::Parse('x')",
		"SELECT [dbo].[MyType]::Parse('x').ToString()",
		"SELECT x::Foo(1) FROM t",
		"SELECT t.x::Foo(1) FROM t",
		"SELECT t.x::Foo(1,2) FROM t",
		"SELECT x::int FROM t",
		"SELECT x::varchar(10) FROM t",
		"SELECT t.x::int FROM t",
		"SELECT x::NUMERIC(10,-2) FROM t",
		"SELECT s.T::M",
		"SELECT MyType::Parse('x')",
		"SELECT 'a'::int",
		"SELECT (x+1)::int FROM t",
		"SELECT x::double precision FROM t",
		"SELECT x::int::varchar(10) FROM t",
	}
	targets := []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse,
		keywords.DialectBigQuery, keywords.DialectRedshift,
	}
	for _, sql := range sqls {
		for _, to := range targets {
			out, err := transpiler.Transpile(sql, keywords.DialectSQLServer, to)
			if err == nil {
				t.Errorf("sqlserver -> %s: %q transpiled to %q, want a refusal", to, sql, out)
				continue
			}
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Errorf("sqlserver -> %s: %q: error %T (%v) is not an *UnsupportedConstructError", to, sql, err, err)
			}
		}
		// SQL Server keeps the form; only delimiters a name does not need are
		// dropped ([dbo].[MyType] becomes dbo.MyType), as for any identifier,
		// and spacing is normalized.
		out, err := transpiler.Transpile(sql, keywords.DialectSQLServer, keywords.DialectSQLServer)
		strip := strings.NewReplacer("[", "", "]", "", " ", "")
		if err != nil || strip.Replace(sql) != strip.Replace(out) {
			t.Errorf("sqlserver -> sqlserver: %q gave %q, %v", sql, out, err)
		}
	}
}
