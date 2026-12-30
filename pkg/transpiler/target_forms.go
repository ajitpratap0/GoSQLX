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
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// adaptSubstring writes SUBSTRING(s FROM a FOR b) as the call Oracle and SQL
// Server read; neither has the FROM ... FOR words (#1149).
func (w *hazardWalk) adaptSubstring(f *ast.FunctionCall) ast.Expression {
	if w.to != dOracle && w.to != dSQLServer || w.from == w.to || len(f.Arguments) < 2 {
		return f
	}
	if _, keyword := f.Arguments[1].(*ast.KeywordArgument); !keyword {
		if w.to == dSQLServer && mysqlFamily(w.from) && negativeNumber(f.Arguments[1]) {
			w.refuseGap("SUBSTRING with a negative start", "use RIGHT() or compute the start from LEN()", f.Pos)
			return f
		}
		if w.to == dOracle && w.from != dOracle {
			// Oracle has SUBSTR only; it counts a negative start from
			// the end, as MySQL does and PostgreSQL does not.
			if !mysqlFamily(w.from) && negativeNumber(f.Arguments[1]) {
				w.refuseGap("SUBSTRING with a negative start", "Oracle's SUBSTR counts a negative start from the end", f.Pos)
				return f
			}
			f.Name = "SUBSTR"
		}
		return f
	}
	words := []string{"FROM", "FOR"}
	args := []ast.Expression{f.Arguments[0]}
	for i, a := range f.Arguments[1:] {
		k, ok := a.(*ast.KeywordArgument)
		if !ok || i > 1 || k.Keyword != words[i] || k.Value == nil {
			return f
		}
		args = append(args, k.Value)
	}
	if w.to == dSQLServer && mysqlFamily(w.from) && negativeNumber(args[1]) {
		// MySQL counts a negative start from the end; SQL Server does not.
		w.refuseGap("SUBSTRING with a negative start", "use RIGHT() or compute the start from LEN()", f.Pos)
		return f
	}
	if len(args) == 2 && w.to == dSQLServer {
		w.refuseGap("SUBSTRING(s FROM n) without FOR", "SQL Server needs the length: SUBSTRING(s, n, LEN(s))", f.Pos)
		return f
	}
	if w.to == dOracle {
		f.Name = "SUBSTR"
	}
	f.Arguments = args
	return f
}

func negativeNumber(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.UnaryExpression:
		return x.Operator == ast.Minus
	case *ast.LiteralValue:
		s, ok := x.Value.(string)
		if !ok {
			return false
		}
		n, err := strconv.ParseFloat(s, 64)
		return err == nil && n < 0
	}
	return false
}

// gapForms refuses functions whose call shape the target does not read.
func (w *hazardWalk) gapForms(f *ast.FunctionCall, name string, pos models.Location) {
	switch name {
	case "MODE":
		if w.to == dMySQL || w.to == dMariaDB || w.to == dSQLServer || w.to == dOracle {
			w.refuseGap("MODE()", "group by the value, order by COUNT(*) and take the first row; Oracle has STATS_MODE()", pos)
		}
	case "ARRAY_AGG":
		if w.to == dOracle && w.from != dOracle && len(f.WithinGroup) > 0 {
			w.refuseGap("ARRAY_AGG() WITHIN GROUP", "use JSON_ARRAYAGG(x ORDER BY ...) or COLLECT", pos)
		}
	case "CONVERT":
		// Oracle's CONVERT changes the character set, not the type.
		if w.to == dOracle && mysqlFamily(w.from) && len(f.Arguments) == 2 {
			w.refuseGap("CONVERT(value, type)", "use CAST(value AS type) with an Oracle type", pos)
		}
	}
}

// gapLocking refuses FOR SHARE where the engine has no shared row lock in that
// spelling.
func (w *hazardWalk) gapLocking(s *ast.SelectStatement, pos models.Location) {
	if s.For == nil || !strings.EqualFold(s.For.LockType, "SHARE") {
		return
	}
	switch {
	case w.to == dOracle && w.from != dOracle:
		w.refuseGap("FOR SHARE", "Oracle has FOR UPDATE only, or LOCK TABLE ... IN SHARE MODE", pos)
	case w.to == dMariaDB && w.from != dMariaDB:
		w.refuseGap("FOR SHARE", "MariaDB writes LOCK IN SHARE MODE", pos)
	}
}

// gapIdentity handles GENERATED ... AS IDENTITY, which MySQL, MariaDB and SQL
// Server do not read. It is rewritten where the target's column behaves alike.
func (w *hazardWalk) gapIdentity(s *ast.CreateTableStatement, pos models.Location) {
	if !mysqlFamily(w.to) && w.to != dSQLServer || mysqlFamily(w.from) || w.from == dSQLServer {
		return
	}
	for i := range s.Columns {
		col := &s.Columns[i]
		keyed := false
		for _, c := range col.Constraints {
			t := strings.ToUpper(c.Type)
			keyed = keyed || strings.HasPrefix(t, "PRIMARY") || strings.HasPrefix(t, "UNIQUE")
		}
		for j := range col.Constraints {
			c := &col.Constraints[j]
			if !isIdentityGeneration(c.Type) {
				continue
			}
			byDefault := strings.Contains(strings.ToUpper(c.Type), "BY DEFAULT")
			switch {
			case mysqlFamily(w.to) && byDefault && keyed && defaultIdentityArgs(c.Args):
				*c = ast.ColumnConstraint{Type: "AUTO_INCREMENT", AutoIncrement: true}
			case w.to == dSQLServer && !byDefault && defaultIdentityArgs(c.Args):
				*c = ast.ColumnConstraint{Type: "IDENTITY", Args: "(1,1)"}
			default:
				w.refuseGap(strings.ToUpper(c.Type), "use the target's AUTO_INCREMENT or IDENTITY column and check whether explicit values may be inserted", pos)
			}
		}
	}
}

// defaultIdentityArgs reports identity options that are the default (1, 1).
func defaultIdentityArgs(args string) bool {
	switch strings.ToUpper(strings.Join(strings.Fields(args), "")) {
	case "", "(1,1)", "(STARTWITH1INCREMENTBY1)":
		return true
	}
	return false
}

// sqliteCollation refuses the collations only SQLite has.
func (w *hazardWalk) sqliteCollation(name string, pos models.Location) {
	if w.from != dSQLite || w.to == dSQLite {
		return
	}
	switch n := strings.ToUpper(name); n {
	case "NOCASE", "RTRIM":
		w.refuseGap("COLLATE "+n, "use a case-insensitive collation or type of the target", pos)
	}
}

// dropMaterialized removes the MATERIALIZED / NOT MATERIALIZED hint of a CTE
// for a target without it. The rows are the same either way, unless the body
// calls a volatile function, where the number of evaluations shows.
func (w *hazardWalk) dropMaterialized(c *ast.CommonTableExpr) {
	if c.Materialized == nil || w.from == w.to || w.to == dPostgres || w.to == dSQLite {
		return
	}
	volatile := false
	ast.Inspect(c.Statement, func(n ast.Node) bool {
		if e, ok := n.(ast.Expression); ok && !repeatableCondition(e) {
			volatile = true
		}
		return !volatile
	})
	if volatile {
		w.refuseGap("MATERIALIZED CTE with a volatile function", "store the CTE in a temporary table", c.Pos)
		return
	}
	c.Materialized = nil
}

// gapTruncate refuses the TRUNCATE options only PostgreSQL has.
func (w *hazardWalk) gapTruncate(s *ast.TruncateStatement, pos models.Location) {
	if w.from == w.to || w.to == dPostgres {
		return
	}
	switch {
	case s.RestartIdentity:
		w.refuseGap("TRUNCATE ... RESTART IDENTITY", "reset the identity or sequence in a separate statement", pos)
	case strings.EqualFold(s.CascadeType, "CASCADE") && w.to != dOracle:
		w.refuseGap("TRUNCATE ... CASCADE", "truncate the referencing tables first", pos)
	case len(s.Tables) > 1 && w.to != dSnowflake:
		w.refuseGap("TRUNCATE of several tables", "write one TRUNCATE TABLE for each table", pos)
	}
}

// gapShow refuses the MariaDB SHOW statements MySQL 8.4 does not read.
func (w *hazardWalk) gapShow(s *ast.ShowStatement, pos models.Location) {
	if w.from != dMariaDB || w.to != dMySQL {
		return
	}
	text := strings.ToUpper(s.ShowType + " " + s.ObjectName)
	for _, form := range []string{"MASTER STATUS", "SLAVE STATUS", "SEQUENCE"} {
		if strings.Contains(text, form) {
			w.refuseGap("SHOW "+form, "MySQL 8.4 writes SHOW BINARY LOG STATUS and SHOW REPLICA STATUS and has no sequences", pos)
			return
		}
	}
}
