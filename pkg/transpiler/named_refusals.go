// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// BigQuery and Redshift use only part of the target walk. The word screen
// includes each spelling tested here, even when it occurs in a subquery.
func (w *hazardWalk) checkSharedSyntax(t reflect.Type, v reflect.Value, pos models.Location) {
	switch t {
	case binaryType:
		w.checkNamedOperator(addr[ast.BinaryExpression](v), pos)
	case selectExtrasT:
		w.checkSelectShape(addr[ast.SelectExtras](v), pos)
	}
}

func (w *hazardWalk) named(name, hint string, pos models.Location) {
	w.require(&hazard{name: name, hint: hint, manual: true}, pos)
}

// The target walk sees the operators left after the ILIKE rewrite.
func (w *hazardWalk) checkNamedOperator(b *ast.BinaryExpression, pos models.Location) {
	if b.CustomOp != nil {
		return
	}
	switch b.Operator {
	case "XOR":
		// MySQL XOR compares truth values and propagates NULL.
		// https://dev.mysql.com/doc/refman/8.4/en/logical-operators.html#operator_xor
		if mysqlFamily(w.from) && !mysqlFamily(w.to) {
			w.named("XOR operator", "compare the two truth values with <> after converting numeric operands to nonzero tests", pos)
		}
	case "ILIKE":
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#like_operator
		if w.to == dBigQuery {
			w.named("ILIKE operator", "use LOWER(value) LIKE LOWER(pattern) after checking the case and collation rules", pos)
		}
	case "MATCH", "GLOB":
		// https://www.sqlite.org/lang_expr.html#the_like_glob_regexp_match_and_extract_operators
		if w.from == dSQLite {
			hint := "use a full-text search predicate for the indexed columns"
			if b.Operator == "GLOB" {
				hint = "convert the glob pattern to a case-sensitive regular expression"
			}
			w.named(b.Operator+" operator", hint, pos)
		}
	case "SOUNDS LIKE":
		// https://dev.mysql.com/doc/refman/8.4/en/string-functions.html#operator_sounds-like
		if mysqlFamily(w.from) && !mysqlFamily(w.to) {
			w.named("SOUNDS LIKE operator", "compare SOUNDEX values after checking the phonetic algorithm", pos)
		}
	}
}

// https://learn.microsoft.com/en-us/sql/t-sql/queries/from-using-pivot-and-unpivot
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
// https://docs.snowflake.com/en/sql-reference/constructs/pivot
func (w *hazardWalk) checkPivot(r *ast.TableReference, pos models.Location) {
	switch w.to {
	case dPostgres, dMySQL, dMariaDB, dClickHouse, dSQLite:
		if p := r.Pivot; p != nil {
			w.named("PIVOT", "group by the remaining columns and aggregate a CASE expression for each output column", located(p.Pos, pos))
		}
		if u := r.Unpivot; u != nil {
			w.named("UNPIVOT", "use UNION ALL with one SELECT per input column and preserve the NULL filter", located(u.Pos, pos))
		}
	}
}

func (w *hazardWalk) checkSelectShape(x *ast.SelectExtras, pos models.Location) {
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
	if x.Model != nil {
		w.require(hzModel, pos)
	}
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#select_as_struct
	if x.SelectAs != ast.SelectAsNone && w.to != dBigQuery {
		w.named("SELECT "+ast.SelectAsText(x.SelectAs), "list the result columns and build the required row value explicitly", pos)
	}
	// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-for-clause-transact-sql
	if f := x.ForOutput; f != nil && w.to != dSQLServer {
		w.named("SQL Server FOR "+f.Kind, "select the fields and serialize the result rows as "+f.Kind+" in the client", pos)
	}
}

func located(pos, fallback models.Location) models.Location {
	if pos.Line > 0 {
		return pos
	}
	return fallback
}

// The remaining checks describe syntax in a query the target parser rejected.
// They do not assume that another engine lacks the feature. In particular
// an option or a literal prefix may work unchanged in another statement.
type rejectedStatement struct {
	hazardWalk
	start models.Location
	word  string
}

// The parser rejected this form. Avoid claiming that the engine has no
// equivalent for the construct or that every spelling fails.
func (d *rejectedStatement) named(name, hint string, pos models.Location) {
	d.found = append(d.found, &UnsupportedConstructError{Target: d.to, Construct: name, Pos: located(pos, d.start), Hint: hint,
		Reason: fmt.Sprintf("cannot translate %s in this form to %s", name, d.to)})
}

// Requoting sets the target delimiter even on bare function names. Read
// the original tree on a verification failure so quoted calls and source
// spellings can still be distinguished. Share one parse across the script.
type verificationSource struct {
	tree *ast.AST
}

func (v *verificationSource) release() {
	if v.tree != nil {
		ast.ReleaseAST(v.tree)
	}
}

func nameVerification(tree *ast.AST, sql, out string, from keywords.SQLDialect, r *refusals, err error) {
	var source verificationSource
	defer source.release()
	source.nameVerification(tree, sql, out, from, r, -1, err)
}

// nameVerification runs only on a failed reparse. For scripts checkOutputs
// normally knows the statement. A script with renumbered parameters must be
// checked as a whole, so count separators in the token stream in that case.
func (v *verificationSource) nameVerification(tree *ast.AST, sql, out string, from keywords.SQLDialect, r *refusals, i int, err error) {
	failure, ok := errors.AsType[*UnsupportedConstructError](err)
	if !ok || !failure.Output {
		r.add(max(i, 0), err)
		return
	}
	if i < 0 {
		i = 0
		if len(tree.Statements) > 1 {
			for _, t := range refusalTokens(out, r.to) {
				if !before(t.Start, failure.Pos) {
					break
				}
				if t.Token.Type == models.TokenTypeSemicolon && i+1 < len(tree.Statements) {
					i++
				}
			}
		}
	}
	start := models.Location{Line: 1, Column: 1}
	if i < len(tree.StatementStarts) {
		start = located(tree.StatementStarts[i], start)
	}
	d := rejectedStatement{hazardWalk: hazardWalk{from: from, to: r.to}, start: start, word: outputWordAt(out, failure.Pos)}
	stmt := tree.Statements[i]
	d.statement(stmt)
	if len(d.found) == 0 {
		if v.tree == nil {
			v.tree, _ = parsehook.ParseForRetarget(sql, from, r.to)
		}
		if v.tree != nil && len(v.tree.Statements) == len(tree.Statements) {
			ast.Inspect(v.tree.Statements[i], d.expression)
		}
	}
	if len(d.found) > 0 {
		for _, e := range d.found {
			e.Pos = located(e.Pos, start)
			r.add(i, e)
		}
		return
	}
	text := sourceNear(tree, i, sql, out, from, r.to, failure.Pos)
	r.add(i, &UnsupportedConstructError{Construct: text, Target: r.to, Pos: start, Cause: failure.Cause,
		Reason: fmt.Sprintf("cannot translate %q to %s: %s", text, r.to, failure.Cause),
		Hint:   "rewrite the indicated part of the statement in the target dialect"})
}

func refusalTokens(sql string, d keywords.SQLDialect) []models.TokenWithSpan {
	tk := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tk)
	tk.SetDialect(d)
	tokens, _ := tk.TokenizeString(sql)
	return tokens
}

// sourceNear looks for the same occurrence of the rejected token in the
// source statement. If a rewrite introduced it, try adjacent tokens first.
// Tokenizer columns are one-based byte offsets within a line.
func sourceNear(tree *ast.AST, i int, sql, out string, from, to keywords.SQLDialect, pos models.Location) string {
	lines := lineOffsets(sql)
	offset := func(text string, lines []int, p models.Location) int {
		if p.Line <= 0 || p.Line > len(lines) || p.Column <= 0 {
			return 0
		}
		return min(len(text), lines[p.Line-1]+p.Column-1)
	}
	lo, hi := 0, len(sql)
	if i < len(tree.StatementStarts) {
		lo = offset(sql, lines, tree.StatementStarts[i])
	}
	if i+1 < len(tree.StatementStarts) {
		hi = offset(sql, lines, tree.StatementStarts[i+1])
	}
	src := sql[lo:max(lo, hi)]
	tokens := refusalTokens(src, from)
	rendered := refusalTokens(out, to)
	at, first := 0, 0
	for j, t := range rendered {
		if before(pos, t.Start) || t.Token.Type == models.TokenTypeEOF {
			break
		}
		if t.Token.Type == models.TokenTypeSemicolon {
			if t.Start == pos {
				break
			}
			first = j + 1
			continue
		}
		at = j
	}
	var match models.Location
	for _, j := range []int{at, at - 1, at + 1, at - 2, at + 2} {
		if j < first || j >= len(rendered) {
			continue
		}
		tok := rendered[j].Token
		if tok.Type == models.TokenTypeEOF || tok.Type == models.TokenTypeSemicolon {
			continue
		}
		occurrence := 0
		for _, t := range rendered[first:j] {
			if strings.EqualFold(tok.Value, t.Token.Value) {
				occurrence++
			}
		}
		for k, t := range tokens {
			if strings.EqualFold(tok.Value, t.Token.Value) {
				match = t.Start
				// Include the preceding word when the parser points at punctuation.
				if k > 0 && len(tok.Value) == 1 && strings.ContainsAny(tok.Value, "(),.") {
					match = tokens[k-1].Start
				}
				if occurrence == 0 {
					break
				}
				occurrence--
			}
		}
		if match.Line > 0 {
			break
		}
	}
	if match.Line > 0 {
		src = src[offset(src, lineOffsets(src), match):]
	}
	src = strings.TrimSpace(src)
	if src == "" {
		src = tree.Statements[i].TokenLiteral()
	}
	end := 0
	for n := 0; n < 40 && end < len(src); n++ {
		_, size := utf8.DecodeRuneInString(src[end:])
		end += size
	}
	return strings.Clone(strings.TrimSpace(src[:end]))
}

func (d *rejectedStatement) statement(stmt ast.Statement) {
	name := stmt.TokenLiteral()
	hint := "use the corresponding administrative command on the target connection"
	switch s := stmt.(type) {
	case *ast.UtilityStatement:
		switch s.Kind {
		case "SYSTEM":
			hint = "run the maintenance operation on the target server separately"
		case "VACUUM", "ANALYZE", "REINDEX", "OPTIMIZE", "CHECK":
			hint = "use the target maintenance command for the affected table or index"
		case "LISTEN", "NOTIFY":
			hint = "send or subscribe to notifications through the application messaging service"
		case "KILL":
			hint = "cancel the query or session using the target connection manager"
		case "SHOW":
			hint = "query the target catalog for the requested metadata"
		case "TABLE":
			hint = "write SELECT * FROM the named table"
		case "LOAD", "BULK":
			hint = "use the target bulk loader with the same field and record delimiters"
		case "GRANT", "REVOKE", "DENY":
			hint = "specify the target privileges and principals explicitly"
		case "COMMENT":
			hint = "record the comment in the target catalog"
		case "RENAME":
			hint = "rename each table with the target DDL and check atomicity"
		}
	// https://www.sqlite.org/lang_transaction.html
	case *ast.TransactionStatement:
		if s.Savepoint != "" && s.Action == "ROLLBACK" {
			name = "ROLLBACK TO SAVEPOINT"
		} else if s.Savepoint == "" && s.Text != "" {
			name = s.Text
		}
		hint = "use the target transaction syntax with the same isolation and savepoint scope"
	// https://www.sqlite.org/pragma.html
	case *ast.PragmaStatement:
		name += " " + s.Name
		hint = "configure the corresponding database or connection setting explicitly"
	case *ast.UseStatement:
		hint = "select the database and schema on the target connection"
	case *ast.ShowStatement:
		name += " " + s.ShowType
		hint = "query the target catalog for the requested metadata"
	case *ast.ExecStatement, *ast.CallStatement, *ast.PrintStatement, *ast.ThrowStatement, *ast.RaiserrorStatement, *ast.TryCatchStatement:
		hint = "write the operation in the target procedural language or run it in the client"
	case *ast.ExplainStatement:
		name += " " + s.Options
		hint = "request a query plan with the target plan options"
	case *ast.AlterSequenceStatement:
		name = "ALTER SEQUENCE"
		hint = "set the increment and restart value with the target sequence syntax"
	case *ast.AlterStatement:
		d.alter(s)
		return
	case *ast.CreateTableStatement:
		d.create(s)
		return
	case *ast.CreateMaterializedViewStatement:
		if s.To != "" {
			name += " ... TO"
		} else if s.Engine != nil || len(s.EngineOptions) > 0 {
			name += " ... ENGINE"
		}
		hint = "define the destination table and refresh query separately"
	case *ast.DropStatement:
		if len(s.Names) == 0 || !strings.HasPrefix(s.Names[0], "#") {
			return
		}
		name += " #temporary table"
		hint = "drop the session temporary table by its target name"
	default:
		return
	}
	d.named(strings.TrimSpace(name), hint, d.start)
}

// https://dev.mysql.com/doc/refman/8.4/en/alter-table.html
// https://clickhouse.com/docs/sql-reference/statements/alter
func (d *rejectedStatement) alter(s *ast.AlterStatement) {
	const hint = "write the schema change as a separate target DDL statement"
	if s.OnCluster != "" {
		d.named("ALTER TABLE ON CLUSTER", "apply the schema change to each intended node", d.start)
	}
	if len(s.Modifiers) > 0 {
		d.named("ALTER "+strings.Join(s.Modifiers, " ")+" TABLE", hint, d.start)
	}
	for _, a := range s.Operations {
		op, ok := a.(*ast.AlterTableOperation)
		if !ok {
			continue
		}
		actionHint := hint
		name := op.Keyword
		switch op.Type {
		case ast.UpdateMutation:
			name = "UPDATE"
			actionHint = "write an UPDATE statement with the same assignments and filter"
		case ast.DeleteMutation:
			name = "DELETE"
			actionHint = "write DELETE FROM with the same filter"
		case ast.AddIndex:
			name = "ADD INDEX"
			actionHint = "use CREATE INDEX on the target table"
		case ast.DropIndex:
			name = "DROP INDEX"
			actionHint = "use DROP INDEX with the target index name"
		case ast.ChangeColumn:
			name = "CHANGE COLUMN"
		case ast.ModifyColumn:
			name = "MODIFY COLUMN"
		case ast.DropConstraint:
			name = "DROP " + op.ConstraintKind
		case ast.AddConstraint:
			name = op.Modifier + " ADD CONSTRAINT"
		case ast.AddColumn:
			name = "ADD COLUMN"
			if len(op.ColumnDefs) > 1 {
				name = "ADD multiple columns"
				actionHint = "write one ADD COLUMN action per column"
			}
			if p := op.ColumnPosition; p != nil {
				if p.First {
					name += " FIRST"
				} else {
					name += " AFTER"
				}
			}
			if c := op.ColumnDef; c != nil {
				for _, cc := range c.Constraints {
					if strings.EqualFold(cc.Type, d.word) || strings.HasPrefix(cc.Type, d.word+" ") {
						name += " " + cc.Type
					}
				}
			}
		}
		if name == "" {
			name, _, _ = strings.Cut(op.Text, "=")
			name, _, _ = strings.Cut(name, " ")
		}
		if name != "" {
			d.named("ALTER TABLE "+strings.TrimSpace(name), actionHint, op.Pos)
		}
	}
}

// https://dev.mysql.com/doc/refman/8.4/en/create-table.html
// https://clickhouse.com/docs/sql-reference/statements/create/table
// https://docs.snowflake.com/en/sql-reference/sql/create-table
// https://www.sqlite.org/lang_createtable.html
func (d *rejectedStatement) create(s *ast.CreateTableStatement) {
	const hint = "define the columns and constraints explicitly and choose the target storage options separately"
	add := func(option string) { d.named("CREATE TABLE "+option, hint, d.start) }
	if strings.HasPrefix(s.Name, "#") {
		add("#temporary table")
	}
	if s.Clone != nil {
		add("CLONE")
	}
	if s.AsTable != "" {
		add("AS table")
	}
	if s.WithSystemVersioning || len(s.PeriodDefinitions) > 0 {
		add("SYSTEM VERSIONING")
	}
	if s.Engine != nil && s.Engine.OrderBy != nil {
		add("ENGINE ... ORDER BY")
	}
	for _, o := range s.Options {
		d.named("CREATE TABLE "+o.Name, hint, o.Pos)
	}
	for _, c := range s.Columns {
		if c.Type == "" && len(c.Constraints) == 0 {
			add("column without a type")
		}
		for _, cc := range c.Constraints {
			if strings.EqualFold(cc.Type, d.word) || strings.HasPrefix(cc.Type, d.word+" ") ||
				cc.Keyword != "" && strings.EqualFold(cc.Keyword, d.word) {
				if cc.Type == "AS" {
					add("computed column AS")
				} else {
					add(cc.Type)
				}
			}
		}
	}
	for _, c := range s.Constraints {
		if c.Cluster != "" {
			add(c.Cluster)
		}
		if c.LikeTable != "" {
			add("LIKE ... INCLUDING")
		}
		if len(c.Exprs) > 0 {
			add("expression index")
		} else if c.IndexName != "" || strings.EqualFold(c.Type, d.word) {
			add(strings.TrimSpace(c.Type + " " + c.Keyword))
		}
	}
}

// Inspect the whole rejected query, including derived tables and CTEs.
func (d *rejectedStatement) expression(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.SelectStatement:
		d.selectClauses(x)
	case *ast.TableReference:
		d.table(x)
	case *ast.JoinClause:
		d.join(x)
	// https://clickhouse.com/docs/sql-reference/statements/select/with
	case *ast.CommonTableExpr:
		if x.ScalarExpr != nil {
			d.named("WITH expression AS "+x.Name, "project the expression in a derived table and refer to its alias", x.Pos)
		}
	case *ast.StarExpression:
		d.star(x)
	case *ast.BinaryExpression:
		d.binary(x)
	case *ast.UnaryExpression:
		// https://dev.mysql.com/doc/refman/8.4/en/logical-operators.html
		if x.Operator == ast.BangNot && mysqlFamily(d.from) && !mysqlFamily(d.to) {
			d.named("! operator", "write NOT around an explicit truth test", x.Pos)
		}
		// https://dev.mysql.com/doc/refman/8.4/en/cast-functions.html#operator_binary
		if x.Operator == ast.MySQLBinary {
			d.named("BINARY expression", "compare binary values or use a binary collation", x.Pos)
		}
	// https://www.sqlite.org/lang_expr.html#the_in_and_not_in_operators
	case *ast.InExpression:
		if x.Bare {
			d.named("IN table", "write IN (SELECT column FROM table)", x.Pos)
		} else if x.Subquery == nil && len(x.List) == 0 {
			d.named("IN ()", "write a false predicate for IN () or a true predicate for NOT IN ()", x.Pos)
		}
	// https://www.postgresql.org/docs/current/functions-comparisons.html
	case *ast.AnyAllExpression:
		if _, ok := x.Array.(*ast.ArrayConstructorExpression); ok && strings.EqualFold(d.word, "ANY") {
			d.named(x.Operator+" "+x.Quantifier+" (ARRAY[...])", "expand the comparisons with OR for ANY or AND for ALL", x.Pos)
		}
	// https://clickhouse.com/docs/sql-reference/functions/conditional-functions
	case *ast.TernaryExpression:
		d.named("?: conditional operator", "write CASE WHEN condition THEN value ELSE alternative END", x.Pos)
	// https://docs.snowflake.com/en/user-guide/querying-semistructured
	case *ast.VariantPath:
		d.named("Snowflake : path", "extract the path with the target JSON function and cast the result explicitly", x.Pos)
	// https://www.postgresql.org/docs/current/rowtypes.html
	case *ast.FieldAccessExpression:
		d.named("field access ."+x.Field, "project the field from the composite value explicitly", x.Pos)
	case *ast.ArraySubscriptExpression:
		if d.from == dClickHouse && d.word == "AS" {
			d.named("subscript [...]", "extract the element with the target collection function", d.start)
		}
	// https://www.postgresql.org/docs/current/arrays.html
	case *ast.ArraySliceExpression:
		d.named("array slice", "use the target array slice function with explicit bounds", d.start)
	case *ast.ArrayConstructorExpression:
		if x.Bracket && strings.HasPrefix(d.word, "[") {
			d.named("array literal [...]", "use the target array constructor or a table of values", d.start)
		}
	case *ast.CastExpression:
		// https://clickhouse.com/docs/sql-reference/functions/type-conversion-functions#cast
		if x.TypeAsString {
			d.named("CAST(value, 'type')", "use CAST(value AS type) with the corresponding target type", d.start)
		}
		if strings.Contains(x.Type, "[]") {
			name := "CAST AS " + x.Type
			if x.DoubleColon {
				name = "::" + x.Type + " cast"
			}
			d.named(name, "cast the elements individually and build a target array", d.start)
		}
	case *ast.CollateExpression:
		if strings.EqualFold(d.word, "COLLATE") || strings.EqualFold(d.word, x.Collation) {
			d.named("COLLATE "+x.Collation, "name a target collation with the required comparison rules", d.start)
		}
	case *ast.FunctionCall:
		d.call(x)
	// https://learn.microsoft.com/en-us/sql/t-sql/data-types/constants-transact-sql
	// https://www.sqlite.org/lang_expr.html#literal_values_constants_
	case *ast.LiteralValue:
		switch p := x.DialectExtras().Prefix; p {
		case "N", "X", "B":
			// Some parsers consume the string as an alias for the prefix
			// and report the following AS or concatenation operator.
			if !strings.HasPrefix(d.word, "'") && d.word != "" && d.word != "AS" && d.word != "||" {
				break
			}
			d.named(p+"'...' literal", "bind the literal as a parameter with the same character or binary type", x.SourcePos())
		}
	case *ast.Identifier:
		if d.from == dClickHouse && !x.Quoted && x.QuoteStyle == 0 && strings.EqualFold(d.word, x.Name) {
			switch strings.ToUpper(x.Name) {
			case "TABLE", "TABLES", "PARTITION":
				d.named("column name "+x.Name, "delimit the column name with the target identifier quotes", x.Pos)
			default:
				// https://clickhouse.com/docs/sql-reference/data-types/tuple
				if x.Table != "" && x.Name != "" && x.Name[0] >= '0' && x.Name[0] <= '9' {
					d.named("tuple field ."+x.Name, "extract the tuple element by position", x.Pos)
				}
			}
		}
	case *ast.InsertStatement:
		d.insert(x)
	case *ast.UpdateStatement:
		d.update(x)
	// https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/changing-deleting-data/delete
	case *ast.DeleteStatement:
		if d.from == dMariaDB && (x.BeforeSystemTime != nil || x.Extras != nil && x.Extras.History != nil) {
			d.named("DELETE HISTORY", "use the target history retention policy", x.Pos)
		}
	// https://learn.microsoft.com/en-us/sql/t-sql/statements/merge-transact-sql
	case *ast.MergeStatement:
		if len(x.Output) > 0 {
			d.named("MERGE OUTPUT", "capture the affected rows in a separate audit table", d.start)
		}
	}
	return true
}

// https://dev.mysql.com/doc/refman/8.4/en/insert.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/INSERT.html
func (d *rejectedStatement) insert(x *ast.InsertStatement) {
	if x.EmptyColumnList && !mysqlFamily(d.to) {
		d.named("INSERT () VALUES ()", "write DEFAULT VALUES or list the columns and their defaults", x.Pos)
	}
	if e := x.Extras; e != nil {
		if len(e.Settings) > 0 {
			d.require(hzSettings, x.Pos)
		}
		if m := e.MultiTable; m != nil {
			name := "INSERT ALL"
			if m.First {
				name = "INSERT FIRST"
			}
			d.named(name, "use separate INSERT ... SELECT statements over the same source snapshot", x.Pos)
		}
		if e.LogErrors != nil {
			d.named("LOG ERRORS", "capture rejected rows in a separate error table", x.Pos)
		}
		if e.TableFunction != nil {
			d.named("INSERT INTO FUNCTION", "write the query result with the target export command", x.Pos)
		}
		for _, m := range e.Modifiers {
			if m == "OVERWRITE" {
				d.named("INSERT OVERWRITE", "replace the destination rows in a transaction", x.Pos)
			}
		}
	}
}

// https://www.sqlite.org/lang_update.html
// https://dev.mysql.com/doc/refman/8.4/en/update.html
func (d *rejectedStatement) update(x *ast.UpdateStatement) {
	for _, a := range x.Assignments {
		if _, ok := a.Column.(*ast.TupleExpression); ok {
			d.named("UPDATE row assignment", "assign each column separately from the same source row", x.Pos)
		}
	}
	if x.Extras != nil {
		if x.Extras.Only {
			d.named("UPDATE ONLY", "restrict the update to rows stored in the parent table", x.Pos)
		}
		for _, j := range x.Extras.Joins {
			if strings.HasPrefix(j.Type, "LEFT") {
				d.named("UPDATE LEFT JOIN", "compute the joined rows in a subquery keyed by the target row", j.Pos)
			}
		}
		for _, m := range x.Extras.Modifiers {
			d.named("UPDATE "+m, "handle conflicting rows explicitly before updating", x.Pos)
		}
	}
}

// https://clickhouse.com/docs/sql-reference/statements/select/join
func (d *rejectedStatement) join(x *ast.JoinClause) {
	switch x.Strictness {
	case "ANTI", "SEMI":
		d.named(x.Strictness+" JOIN", "test for matching rows with NOT EXISTS or EXISTS", x.Pos)
	case "ANY":
		d.named("ANY JOIN", "choose one matching row per key before joining", x.Pos)
	}
	if x.Strictness == "ASOF" || x.MatchCondition != nil || strings.Contains(x.Type, "ASOF") {
		d.named("ASOF JOIN", "rank eligible matches by time for each left row", x.Pos)
	}
}

// https://docs.snowflake.com/en/sql-reference/sql/select
func (d *rejectedStatement) star(x *ast.StarExpression) {
	const hint = "list the desired result columns and expressions explicitly"
	if len(x.Apply) > 0 {
		d.named("* APPLY", hint, d.start)
	}
	if len(x.Exclude) > 0 {
		d.named("* "+x.ExcludeKeyword, hint, d.start)
	}
	if len(x.Replace) > 0 {
		d.named("* REPLACE", hint, d.start)
	}
	if len(x.Rename) > 0 {
		d.named("* RENAME", hint, d.start)
	}
	if x.Ilike != nil {
		d.named("* ILIKE", hint, d.start)
	}
}

func (d *rejectedStatement) binary(b *ast.BinaryExpression) {
	if b.CustomOp != nil {
		return
	}
	switch b.Operator {
	// https://docs.snowflake.com/en/sql-reference/functions/ilike_any
	case "ILIKE ANY", "ILIKE ALL":
		d.named(b.Operator, "write separate case-insensitive comparisons joined by OR for ANY or AND for ALL", b.Pos)
	// https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html#operator_equal-to
	case "<=>":
		if mysqlFamily(d.from) && !mysqlFamily(d.to) {
			d.named("<=> operator", "use IS NOT DISTINCT FROM or compare NULL cases explicitly", b.Pos)
		}
	// https://www.sqlite.org/lang_expr.html#operators_and_parse_affecting_attributes
	case "IS", "IS NOT":
		if d.from == dSQLite {
			if l, ok := b.Right.(*ast.LiteralValue); ok && (l.Value == nil || l.Type == "bool") {
				return
			}
			d.named("SQLite "+b.Operator+" operator", "use IS NOT DISTINCT FROM for IS or IS DISTINCT FROM for IS NOT", b.Pos)
		}
	case "==":
		if d.from == dSQLite {
			d.named("== operator", "write = for equality", b.Pos)
		}
	// https://www.postgresql.org/docs/current/functions-json.html
	// https://www.postgresql.org/docs/current/functions-geometry.html
	// https://www.postgresql.org/docs/current/functions-net.html
	case "?", "?|", "?&", "<->", "<<":
		if d.from == dPostgres {
			d.named("PostgreSQL "+b.Operator+" operator", "use a target function for the operand types", b.Pos)
		}
	}
}

func (d *rejectedStatement) selectClauses(s *ast.SelectStatement) {
	if x := s.Extras; x != nil {
		// https://dev.mysql.com/doc/refman/8.4/en/select.html
		for _, mod := range x.SelectModifiers {
			if strings.HasPrefix(mod, "SQL_") {
				hint := "configure the cache or query plan separately"
				if mod == "SQL_CALC_FOUND_ROWS" {
					hint = "run a separate COUNT query over the same result before the row limit"
				}
				d.named(mod, hint, s.Pos)
			}
		}
		// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-into-clause-transact-sql
		if x.Into != nil {
			if x.Into.Kind == ast.SelectIntoTable {
				d.named("SELECT ... INTO "+x.Into.Table, "use CREATE TABLE ... AS SELECT with the required table lifetime", s.Pos)
			} else if x.Into.Kind == ast.SelectIntoOutfile || x.Into.Kind == ast.SelectIntoDumpfile {
				d.named("INTO "+x.Into.Kind, "export the query result from the client", s.Pos)
			}
		}
		// https://clickhouse.com/docs/sql-reference/statements/select/format
		if x.OutputFormat != "" {
			d.require(hzFormat, s.Pos)
		}
		// https://clickhouse.com/docs/sql-reference/statements/select/limit-by
		if x.LimitBy != nil {
			d.require(hzLimitBy, s.Pos)
		}
		// https://mariadb.com/docs/server/ha-and-performance/optimization-and-tuning/query-optimizations/limit-rows-examined
		if x.RowsExamined != nil {
			d.named("LIMIT ROWS EXAMINED", "set a scan budget on the target connection", s.Pos)
		}
	}
	// https://clickhouse.com/docs/sql-reference/statements/select/settings
	if len(s.Settings) > 0 {
		d.require(hzSettings, s.Pos)
	}
	// https://clickhouse.com/docs/sql-reference/statements/select/prewhere
	if s.PrewhereClause != nil {
		d.require(hzPrewhere, s.Pos)
	}
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
	if s.Limit != nil && d.to == dOracle && strings.EqualFold(d.word, "LIMIT") {
		d.named("LIMIT in a subquery", "use FETCH FIRST n ROWS ONLY inside the subquery", s.Pos)
	}
	// https://clickhouse.com/docs/sql-reference/statements/select/sample
	if s.Sample != nil {
		d.named("SAMPLE", "specify the sampling unit and size in the target sampling clause", s.Pos)
	}
	// https://clickhouse.com/docs/sql-reference/statements/select/array-join
	if s.ArrayJoin != nil {
		d.named("ARRAY JOIN", "expand each array into rows and join those rows", s.Pos)
	}
	if s.ConnectBy != nil {
		d.require(hzConnectBy, s.Pos)
	}
	// https://docs.snowflake.com/en/sql-reference/constructs/qualify
	if s.Qualify != nil && strings.EqualFold(d.word, "QUALIFY") {
		d.named("QUALIFY", "filter the computed window columns in an outer SELECT", s.Pos)
	}
	// https://dev.mysql.com/doc/refman/8.4/en/innodb-locking-reads.html
	if s.For != nil && s.For.LockInShareMode {
		d.named("LOCK IN SHARE MODE", "request a shared row lock in the target transaction", s.Pos)
	}
	// https://clickhouse.com/docs/sql-reference/statements/select/order-by
	for _, o := range s.OrderBy {
		if o.WithFill != nil {
			d.named("ORDER BY WITH FILL", "join the results to a complete series of sort keys", s.Pos)
		}
		if id, ok := o.Expression.(*ast.Identifier); ok && id.Name == "ALL" && !id.Quoted {
			d.named("ORDER BY ALL", "list each sort key explicitly", id.Pos)
		}
	}
}

func (d *rejectedStatement) table(r *ast.TableReference) {
	// https://learn.microsoft.com/en-us/sql/t-sql/statements/create-table-transact-sql
	if d.from == dSQLServer && strings.HasPrefix(r.Name, "#") {
		d.named("temporary table "+r.Name, "create and reference a session temporary table by its target name", d.start)
	}
	if d.from == dSQLServer && strings.Contains(r.Name, "..") {
		d.named("omitted schema in "+r.Name, "write the schema name explicitly", d.start)
	}
	if r.ColumnAliases != nil && len(r.ColumnAliases.Types) > 0 {
		d.named("typed column alias list", "project each result column with an explicit cast", d.start)
	}
	if r.Pivot != nil {
		d.named("PIVOT", "aggregate a CASE expression for each output column", r.Pivot.Pos)
	}
	if r.Unpivot != nil {
		d.named("UNPIVOT", "write one SELECT per input column joined by UNION ALL", r.Unpivot.Pos)
	}
	if r.Final {
		d.named("FINAL", "select the final version of each row explicitly", d.start)
	}
	// https://www.postgresql.org/docs/current/queries-table-expressions.html
	if r.Only {
		d.named("FROM ONLY", "query the parent rows without inherited rows", d.start)
	}
	if r.WithOrdinality {
		d.named("WITH ORDINALITY", "emit a position column when generating the rows", d.start)
	}
	// https://docs.snowflake.com/en/sql-reference/constructs/at-before
	if r.TimeTravel != nil {
		d.named(r.TimeTravel.Kind+" time travel", "read the required historical snapshot explicitly", r.TimeTravel.Pos)
	}
	// https://docs.snowflake.com/en/sql-reference/constructs/match_recognize
	if r.MatchRecognize != nil {
		d.named("MATCH_RECOGNIZE", "identify the partitions and ordered matches with window functions", r.MatchRecognize.Pos)
	}
	// https://learn.microsoft.com/en-us/sql/relational-databases/tables/querying-data-in-a-system-versioned-temporal-table
	if r.ForSystemTime != nil {
		d.named("FOR SYSTEM_TIME", "filter a history table by its validity period", r.ForSystemTime.Pos)
	}
	if m := r.Modifiers; m != nil {
		if len(m.RowsFrom) > 0 {
			d.named("ROWS FROM", "join the generated rows by ordinality", d.start)
		}
		if m.Sample != nil {
			d.named("SAMPLE", "specify the sampling unit and size in the target sampling clause", d.start)
		}
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
		if m.DBLink != "" {
			d.named("database link @"+m.DBLink, "stage the remote rows in a local table", d.start)
		}
		if len(m.Partitions) > 0 || m.PartitionFor != nil {
			d.named("PARTITION", "filter by the partition key and its bounds", d.start)
		}
		if f := m.Flashback; f != nil {
			name := "AS OF"
			if f.Versions {
				name = "VERSIONS BETWEEN"
			}
			d.named(name+" "+f.Kind, "query a historical snapshot or a versioned table", f.Pos)
		}
	}
}

func (d *rejectedStatement) call(f *ast.FunctionCall) {
	if f.NameQuote != 0 || strings.Contains(f.Name, ".") {
		return
	}
	name := strings.ToUpper(f.Name)
	switch {
	case d.from == dClickHouse && len(f.Parameters) > 0:
		// The two argument lists identify the syntax independently of the function name.
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/parametric-functions
		d.named(f.Name+"(...)(...) parametric aggregate", "write the aggregate with its parameters in the target argument list", f.Pos)
	case d.from == dClickHouse && f.Name == "cluster":
		// https://clickhouse.com/docs/sql-reference/table-functions/cluster
		d.named("cluster()", "stage the distributed rows in a local table", f.Pos)
	case d.from == dClickHouse && f.Name == "extract":
		// https://clickhouse.com/docs/sql-reference/functions/string-search-functions#extract
		d.named("extract()", "use the target regular expression extraction function", f.Pos)
	case d.from == dClickHouse && f.Name == "any":
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/any
		d.named("ClickHouse any()", "choose a representative row explicitly for each group", f.Pos)
	case mysqlFamily(d.from) && name == "INTERVAL":
		// https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html#function_interval
		d.named("INTERVAL()", "write a CASE expression for the ordered thresholds and the NULL case", f.Pos)
	case (mysqlFamily(d.from) || d.from == dOracle) && name == "JSON_TABLE":
		// https://dev.mysql.com/doc/refman/8.4/en/json-table-functions.html
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/JSON_TABLE.html
		// https://mariadb.com/docs/server/reference/sql-functions/special-functions/json-functions/json_table
		d.named("JSON_TABLE ... COLUMNS", "expand the JSON rows and extract each typed column explicitly", f.Pos)
	case d.from == dSQLServer && name == "OPENROWSET":
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/openrowset-transact-sql
		d.named("OPENROWSET", "load the external rows into a staging table", f.Pos)
	case d.from == dOracle && name == "MULTISET":
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/CAST.html
		d.named("MULTISET", "aggregate the subquery rows into a target collection", f.Pos)
	case d.from == dOracle && name == "JSON_OBJECT":
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/JSON_OBJECT.html
		d.named("JSON_OBJECT ... VALUE", "construct a JSON object from explicit key and value pairs", f.Pos)
	}
}
