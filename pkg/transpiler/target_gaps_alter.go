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
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ALTER TABLE for the target engine (see target_gaps.go).

func (w *hazardWalk) gapAlter(s *ast.AlterStatement, pos models.Location) {
	ops := s.Operations
	if len(ops) == 0 && s.Operation != nil {
		ops = []ast.AlterOperation{s.Operation}
	}
	refuse := func(construct, hint string) { w.refuseGap(construct, hint, pos) }
	if len(s.Modifiers) > 0 && w.to != dMariaDB {
		refuse("ALTER "+strings.Join(s.Modifiers, " ")+" TABLE", "leave the modifier out")
	}
	adds := 0
	for _, o := range ops {
		op, ok := o.(*ast.AlterTableOperation)
		if !ok || op == nil || w.refusesAction(op, pos) {
			continue
		}
		noIfExists := w.to == dMySQL || w.to == dOracle
		switch op.Type {
		case ast.AddColumn:
			adds++
			if op.IfNotExists && (noIfExists || w.to == dSQLServer) {
				refuse("ADD COLUMN IF NOT EXISTS", "check the catalog before adding the column")
			}
			if op.Parenthesized && w.to == dSQLServer {
				refuse("ADD (...)", "write ADD without parentheses")
			}
			if w.to == dSQLServer || w.to == dOracle {
				// Both read ADD column, without the word COLUMN.
				op.NoColumnKeyword, op.ColumnKeyword = true, false
			}
		case ast.DropColumn:
			if op.IfExists && noIfExists {
				refuse("DROP COLUMN IF EXISTS", "check the catalog before dropping the column")
			}
		case ast.DropConstraint:
			if op.ConstraintKind == "PRIMARY KEY" && (w.to == dSQLServer || w.to == dClickHouse) {
				refuse("DROP PRIMARY KEY", "drop the constraint by its name")
			}
			if op.IfExists && noIfExists {
				refuse("DROP CONSTRAINT IF EXISTS", "check the catalog before dropping the constraint")
			}
			if op.ConstraintKind == "CHECK" && w.to == dMariaDB {
				refuse("DROP CHECK", "MariaDB writes DROP CONSTRAINT name")
			}
		case ast.AddIndex:
			if w.from == dClickHouse && w.to != dClickHouse {
				refuse("ClickHouse data-skipping index", "create the target's index with CREATE INDEX")
			}
			if op.IfNotExists && noIfExists {
				refuse("ADD INDEX IF NOT EXISTS", "check the catalog before adding the index")
			}
			if w.to == dOracle || w.to == dClickHouse || w.to == dSQLServer {
				refuse("ALTER TABLE ADD INDEX", "use CREATE INDEX")
			}
		case ast.DropIndex:
			if op.IfExists && noIfExists {
				refuse("DROP INDEX IF EXISTS", "check the catalog before dropping the index")
			}
		case ast.DropPartition:
			if op.IfExists && noIfExists {
				refuse("DROP PARTITION IF EXISTS", "check the catalog before dropping the partition")
			}
			if (w.from == dClickHouse) != (w.to == dClickHouse) {
				refuse("DROP PARTITION", "ClickHouse names partitions by value; write the target's form")
			}
		case ast.AlterColumn:
			w.gapAlterColumn(op, pos)
		case ast.ModifyColumn:
			if w.to == dOracle && mysqlFamily(w.from) {
				refuse("MODIFY COLUMN", "Oracle writes MODIFY column with only the parts that change")
			}
			if op.Parenthesized && w.to != dOracle {
				refuse("MODIFY (...)", "write one ALTER COLUMN or MODIFY COLUMN for each column")
			}
		case ast.RenameColumn:
			if w.to == dSQLServer && w.from != dSQLServer {
				refuse("ALTER TABLE RENAME COLUMN", "use sp_rename")
			}
		case ast.RenameTable:
			if w.to == dSQLServer || w.to == dClickHouse {
				refuse("ALTER TABLE RENAME TO", "use sp_rename in SQL Server and RENAME TABLE in ClickHouse")
			}
		case ast.AddConstraint:
			if c := op.Constraint; c != nil && w.to == dClickHouse && !strings.EqualFold(c.Type, "CHECK") {
				refuse("ALTER TABLE ADD "+strings.ToUpper(c.Type), "ClickHouse has CHECK and ASSUME constraints only")
			}
			if op.ConstraintSuffix != "" && w.to != dPostgres &&
				strings.Contains(strings.ToUpper(op.ConstraintSuffix), "NOT VALID") {
				refuse("constraint NOT VALID", "add the constraint so that existing rows are checked")
			}
			if op.Modifier != "" && w.to != dSQLServer {
				refuse(op.Modifier+" ADD constraint", "leave the words out")
			}
			if op.Clustering != "" && w.to != dSQLServer {
				refuse("SQL Server "+op.Clustering+" constraint", "leave the word out")
			}
		case ast.AddProjection, ast.ClearProjection, ast.DropProjection, ast.MaterializeProjection:
			if w.to != dClickHouse {
				refuse("ClickHouse projection", "")
			}
		case ast.AlterPartitioning:
			if w.from == dMariaDB && w.to == dMySQL && (op.IfExists || op.IfNotExists) {
				refuse("MariaDB partition action with IF [NOT] EXISTS", "MySQL has no IF [NOT] EXISTS here")
			}
			if mysqlFamily(w.from) && !mysqlFamily(w.to) {
				refuse("MySQL partition action", "write the target's partition statement")
			}
		case ast.AlterTableOther:
			w.gapAlterOther(op, pos)
		}
	}
	if adds > 1 && (w.to == dSQLServer || w.to == dOracle) {
		refuse("several ADD COLUMN actions", "write one ALTER TABLE for each column")
	}
}

// refusesAction reports an action that checkAlterSyntax refuses as a whole, so
// that it is not listed a second time.
func (w *hazardWalk) refusesAction(op *ast.AlterTableOperation, pos models.Location) bool {
	probe := hazardWalk{from: w.from, to: w.to}
	probe.checkAlterSyntax(op, pos)
	return len(probe.late) > 0
}

func (w *hazardWalk) gapAlterColumn(op *ast.AlterTableOperation, pos models.Location) {
	if op.AlterColumnOp == nil || w.to == dPostgres || w.to == dSQLite {
		return
	}
	switch a := *op.AlterColumnOp; {
	case a == ast.AlterColumnSetDefault || a == ast.AlterColumnDropDefault:
		if w.to == dSQLServer || w.to == dOracle || w.to == dClickHouse {
			w.refuseGap("ALTER COLUMN ... SET | DROP DEFAULT",
				"SQL Server uses default constraints; Oracle writes MODIFY column DEFAULT x; ClickHouse MODIFY COLUMN", pos)
		}
	case a == ast.AlterColumnSetNotNull || a == ast.AlterColumnDropNotNull:
		w.refuseGap("ALTER COLUMN ... SET | DROP NOT NULL", "restate the column's full definition in the target's form", pos)
	case a == ast.AlterColumnSetDataType && w.from == dPostgres:
		w.refuseGap("ALTER COLUMN ... TYPE", "write the target's ALTER COLUMN or MODIFY with the full definition", pos)
	}
}

// alterActions maps the first word of an ALTER TABLE action kept as written
// to the engines that have it.
var alterActions = map[string][]string{
	"DISABLE":    {"oracle", "sqlserver", "postgresql", "mysql", "mariadb"},
	"ENABLE":     {"oracle", "sqlserver", "postgresql", "mysql", "mariadb"},
	"REORGANIZE": {"mysql", "mariadb"},
	"COMMENT":    {"clickhouse", "mysql", "mariadb"},
	"MOVE":       {"oracle", "sqlserver"},
	"ATTACH":     {"postgresql"},
	"DETACH":     {"postgresql"},
	"TRUNCATE":   {"mysql", "mariadb", "oracle", "clickhouse"},
}

func (w *hazardWalk) gapAlterOther(op *ast.AlterTableOperation, pos models.Location) {
	words := sqlWords(op.Keyword + " " + op.Text)
	if w.from == dMariaDB && w.to == dMySQL && (slices.Contains(words, "EXISTS") || slices.Contains(words, "VERSIONING")) {
		w.refuseGap("MariaDB ALTER TABLE "+strings.TrimSpace(op.Keyword), "MySQL has no IF [NOT] EXISTS here and no system versioning", pos)
		return
	}
	if sameFamily(w.from, w.to) {
		return
	}
	if len(words) == 0 {
		return
	}
	at := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	bad := false
	if accepts, ok := alterActions[words[0]]; ok {
		bad = !slices.Contains(accepts, string(w.to))
	}
	switch {
	// ENABLE and DISABLE take different objects in each engine.
	case words[0] == "DISABLE" || words[0] == "ENABLE":
		switch {
		case slices.Contains(words, "SECURITY"):
			bad = w.to != dPostgres
		case slices.Contains(words, "CONSTRAINT"):
			bad = w.to != dOracle
		case at(1) == "KEYS":
			bad = !mysqlFamily(w.to)
		}
	case words[0] == "SET" && (at(1) == "" || at(1) == "TAG" || strings.HasPrefix(at(1), "DATA_RETENTION")):
		bad = true
	case words[0] == "SET" && w.from == dPostgres:
		bad = w.to != dPostgres
	case words[0] == "TRUNCATE" && w.to == dOracle && slices.Contains(words, "ALL"):
		bad = true
	case (words[0] == "DROP" || words[0] == "ADD" || words[0] == "MODIFY") && w.from == dClickHouse:
		bad = w.to != dClickHouse
	case words[0] == "COMMENT" && w.from == dClickHouse:
		bad = w.to != dClickHouse
	case words[0] == "MODIFY" && slices.Contains(words, "MASKING"):
		bad = true
	case words[0] == "ADD" && at(1) == "SYSTEM":
		bad = w.to != dMariaDB
	case words[0] == "ADD" && at(1) == "PARTITION" && (w.to == dOracle || w.from == dOracle ||
		w.to == dMySQL && slices.Contains(words, "EXISTS")):
		bad = true
	}
	if bad {
		w.refuseGap(dialectName(w.from)+" ALTER TABLE "+strings.TrimSpace(op.Keyword), "this action is engine-specific", pos)
	}
}
