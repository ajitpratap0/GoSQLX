// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// translateQueryForms shares one walk between the clauses that need the
// original projection and joins, after NULL placement but before the rules.
func translateQueryForms(stmt ast.Statement, from, to keywords.SQLDialect, words wordSet, hints bool) error {
	lateral := words.has(wordApply | wordLateral)
	groups := words.has(wordGroup) && (to == dOracle || to == dSQLServer) && from != dOracle && from != dSQLServer
	distinct := words.has(wordDistinct) && from == dPostgres && to != dClickHouse
	if !lateral && !groups && !distinct && !hints {
		return nil
	}

	q := queryForms{from: from, to: to}
	q.root, _ = stmt.(*ast.SelectStatement)
	ast.Inspect(stmt, func(n ast.Node) bool {
		if hints {
			q.hints(n)
		}
		switch s := n.(type) {
		case *ast.SetOperation:
			if distinct || hints && from == dSQLServer {
				if q.operands == nil {
					q.operands = make(map[*ast.SelectStatement]bool)
				}
				for _, operand := range []ast.Statement{s.Left, s.Right} {
					if sel, ok := operand.(*ast.SelectStatement); ok {
						q.operands[sel] = true
					}
				}
			}
		case *ast.SelectStatement:
			if lateral {
				q.lateralFrom(s)
			}
			if distinct && len(s.DistinctOnColumns) > 0 {
				q.distinctOn(s)
			}
			if groups && len(s.GroupBy) > 0 {
				q.groupPositions(s)
			}
		case *ast.JoinClause:
			if lateral {
				q.applyJoin(s)
			}
		}
		return true
	})
	return allFound(q.found)
}

type queryForms struct {
	from, to  keywords.SQLDialect
	found     []*UnsupportedConstructError
	root      *ast.SelectStatement
	joinNulls bool
	pos       models.Location
	operands  map[*ast.SelectStatement]bool
}

func (q *queryForms) refuse(pos models.Location, name, hint string) {
	q.found = append(q.found, &UnsupportedConstructError{Construct: name, Pos: pos, Target: q.to, Hint: hint})
}

func needsHints(sql string, from keywords.SQLDialect, words wordSet) bool {
	switch from {
	case dMySQL, dMariaDB:
		return words.has(wordIgnore|wordPriority|wordQuick|wordDelayed|wordStraight) ||
			words.has(wordIndex|wordKey) && (words.has(wordForce) || containsFold(sql, "use"))
	case dSQLite:
		return words.has(wordIndex)
	case dSQLServer:
		// Legacy table hints can omit WITH.
		return words.has(wordJoin) && (containsFold(sql, "hash") || containsFold(sql, "merge") || containsFold(sql, "loop") || containsFold(sql, "remote")) ||
			strings.IndexByte(sql, '(') >= 0 && (words.has(wordWith|wordOption|wordLock|wordRead|wordSnapshot|wordSerializable|wordForce) ||
				containsFold(sql, "nowait") || containsFold(sql, "noexpand"))
	}
	return false
}

// Scheduling and storage hints leave the selected rows alone. IGNORE can
// discard rows, so dmlModifiers handles it separately.
// https://dev.mysql.com/doc/refman/8.4/en/insert.html
// https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/changing-deleting-data/delete
func planModifier(m string) bool {
	switch m {
	case "LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED", "QUICK", "STRAIGHT_JOIN":
		return true
	}
	return false
}

func (q *queryForms) dmlModifiers(mods []string, pos models.Location) []string {
	if !mysqlFamily(q.to) && q.to != dGeneric && slices.Contains(mods, "IGNORE") {
		q.refuse(pos, "MySQL statement modifier IGNORE", "handle duplicate keys and conversion errors explicitly")
	}
	return slices.DeleteFunc(mods, planModifier)
}

func (q *queryForms) hints(n ast.Node) {
	switch s := n.(type) {
	case *ast.SelectStatement:
		q.pos = s.Pos
		if q.from == dSQLServer {
			q.selectHints(s)
		} else if mysqlFamily(q.from) && s.Extras != nil {
			s.Extras.SelectModifiers = slices.DeleteFunc(s.Extras.SelectModifiers, planModifier)
		}
	case *ast.InsertStatement:
		q.pos = s.Pos
		if mysqlFamily(q.from) && s.Extras != nil {
			s.Extras.Modifiers = q.dmlModifiers(s.Extras.Modifiers, s.Pos)
		}
	case *ast.UpdateStatement:
		q.pos = s.Pos
		if mysqlFamily(q.from) && s.Extras != nil {
			s.Extras.Modifiers = q.dmlModifiers(s.Extras.Modifiers, s.Pos)
		}
	case *ast.DeleteStatement:
		q.pos = s.Pos
		if mysqlFamily(q.from) && s.Extras != nil {
			s.Extras.Modifiers = q.dmlModifiers(s.Extras.Modifiers, s.Pos)
		}
	case *ast.JoinClause:
		q.pos = s.Pos
		// These select an algorithm or join order. STRAIGHT_JOIN already has type INNER.
		// https://learn.microsoft.com/en-us/sql/t-sql/queries/hints-transact-sql-join
		// https://dev.mysql.com/doc/refman/8.4/en/join.html
		if s.Hint == "STRAIGHT_JOIN" && s.Condition == nil && len(s.Using) == 0 {
			s.Type = "CROSS"
		}
		if q.from == dSQLServer || mysqlFamily(q.from) {
			s.Hint = ""
		}
	case *ast.TableReference:
		if m := s.Modifiers; m != nil {
			// SQLite requires the named index to exist even though it cannot
			// change the rows of a successful query.
			// https://www.sqlite.org/lang_indexedby.html
			// https://dev.mysql.com/doc/refman/8.4/en/index-hints.html
			if q.from == dSQLite {
				m.IndexedBy, m.NotIndexed = "", false
			}
			if mysqlFamily(q.from) {
				m.IndexHints = nil
			}
		}
		if q.from == dSQLServer && len(s.TableHints) > 0 {
			q.tableHints(s, nil, q.pos)
		}
	}
}

// MAXRECURSION aborts the statement on reaching the bound. Zero removes it.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/hints-transact-sql-query
// https://dev.mysql.com/doc/refman/8.4/en/with.html
// https://clickhouse.com/docs/sql-reference/statements/select/with
// https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables#max_recursive_iterations
// https://cloud.google.com/bigquery/docs/recursive-ctes#troubleshoot_iteration_limit_errors
func (q *queryForms) selectHints(s *ast.SelectStatement) {
	if s.Extras != nil {
		for _, h := range s.Extras.QueryHints {
			if h.Name != "MAXRECURSION" {
				continue
			}
			if n, ok := intValue(h.Value); !ok || n != 0 {
				q.refuse(s.Pos, h.Name, "SQL Server raises an error at that depth. Enforce the same bound explicitly")
			} else {
				switch q.to {
				case dPostgres, dSQLite, dOracle, dRedshift, dSnowflake:
				default:
					q.refuse(s.Pos, "MAXRECURSION 0", "check the target recursion limit before removing the unlimited recursion hint")
				}
			}
		}
		s.Extras.QueryHints = nil
	}
	for i := range s.From {
		if len(s.From[i].TableHints) > 0 {
			q.tableHints(&s.From[i], s, s.Pos)
		}
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		// The first join carries a copy of the first FROM table.
		j.Left.TableHints = nil
		if len(j.Right.TableHints) > 0 {
			q.tableHints(&j.Right, nil, j.Pos)
		}
	}
}

// Only a single base table can take a query-wide row lock. READPAST alone
// would skip rows without taking the update locks of FOR UPDATE.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/hints-transact-sql-table
// https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
// https://dev.mysql.com/doc/refman/8.4/en/innodb-locking-reads.html
// https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/selecting-data/select
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
func (q *queryForms) tableHints(r *ast.TableReference, s *ast.SelectStatement, pos models.Location) {
	var update, skip bool
	for _, h := range r.TableHints {
		name, _, _ := strings.Cut(h, "(")
		switch name {
		case "NOLOCK", "READUNCOMMITTED", "READCOMMITTED", "ROWLOCK", "PAGLOCK", "TABLOCK", "INDEX", "FORCESEEK", "FORCESCAN", "NOEXPAND":
		case "UPDLOCK":
			update = true
		case "READPAST":
			skip = true
		default:
			q.refuse(pos, "SQL Server table hint "+h, "choose the target transaction isolation and locking behavior explicitly")
		}
	}
	r.TableHints = nil
	if !update && !skip {
		return
	}
	if update && s != nil && !q.operands[s] && len(s.From) == 1 && len(s.Joins) == 0 && r.Name != "" && r.TableFunc == nil &&
		!s.Distinct && len(s.GroupBy) == 0 && s.Having == nil && s.For == nil && !selectHasAnalytics(s) && hzLocking.allows(q.to) &&
		!(q.to == dOracle && (s != q.root || s.Top != nil || s.Fetch != nil || s.HasOffset())) {
		s.For = &ast.ForClause{LockType: "UPDATE", SkipLocked: skip}
		return
	}
	name := "READPAST"
	if update {
		name = "UPDLOCK"
		if skip {
			name += ", READPAST"
		}
	}
	q.refuse(pos, "SQL Server table hint "+name, "use an explicit locking read on a single table where the target supports it")
}
