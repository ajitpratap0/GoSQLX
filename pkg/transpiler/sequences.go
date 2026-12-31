// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

func sequencesNeeded(words wordSet, from keywords.SQLDialect, sql string) bool {
	valueFor := func() bool {
		return words.has(wordValue) && (containsFold(sql, "next") || from == dMariaDB && containsFold(sql, "previous"))
	}
	switch from {
	case dPostgres, dOracle, dSnowflake:
		return words.has(wordNextSet | wordCurrval)
	case dSQLServer:
		return valueFor()
	case dMariaDB:
		return words.has(wordNextSet) || valueFor()
	}
	return false
}

type sequenceRef struct {
	name, construct string
	quote           ast.NameQuote
	dots            ast.NameDots
	current         bool
	pos             models.Location
}

// Each SELECT and each VALUES row has its own calls. Oracle and SQL Server
// reuse a sequence value within a row. PostgreSQL, Snowflake and MariaDB
// advance the sequence on every call.
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Sequence-Pseudocolumns.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/next-value-for-transact-sql
// https://www.postgresql.org/docs/current/functions-sequence.html
// https://docs.snowflake.com/en/user-guide/querying-sequences
// https://mariadb.com/docs/server/reference/sql-structure/sequences/sequence-functions/next-value-for-sequence_name
func translateSequences(stmt ast.Statement, sql string, from, to keywords.SQLDialect, index int, refused *refusals) {
	type row struct{ seen map[string]bool }
	var lines []int
	rows := map[ast.Node]*row{}
	var stack []*row
	repl := map[ast.Expression]ast.Expression{}
	root := &row{}
	ast.Inspect(stmt, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		scope := root
		if len(stack) > 0 {
			scope = stack[len(stack)-1]
		}
		switch x := n.(type) {
		case *ast.SelectStatement:
			scope = &row{}
		case *ast.InsertStatement:
			for _, values := range x.Values {
				r := &row{}
				for _, v := range values {
					rows[v] = r
				}
			}
		case ast.Expression:
			if r := rows[x]; r != nil {
				scope = r
			}
			ref := readSequence(x, from, sql, &lines)
			if ref.construct != "" {
				var hint string
				switch {
				case ref.name == "" || ref.dots.PartCount(ref.name, ref.quote) > 2 || (to == dOracle || to == dSnowflake) && ref.dots > 127:
					hint = "use a literal sequence name with an optional schema"
				case !hzSequence.allows(to):
					hint = "the target has no equivalent, so supply the sequence value separately"
				case ref.current && (to == dSnowflake || to == dSQLServer):
					hint = "save the generated value when advancing the sequence"
				case !ref.current:
					if scope.seen == nil {
						scope.seen = make(map[string]bool)
					}
					key := ref.key(from)
					if scope.seen[key] {
						hint = "generate the value once per row and reference it by name"
					}
					scope.seen[key] = true
				}
				if hint != "" {
					// Keep the target syntax check from reporting the same call again.
					repl[x] = rowInt(0)
					refused.add(index, &UnsupportedConstructError{Construct: ref.construct, Target: to, Pos: ref.pos, Hint: hint})
				} else {
					repl[x] = ref.expression(from, to)
				}
			}
		}
		stack = append(stack, scope)
		return true
	})
	if len(repl) > 0 {
		_ = rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) { return repl[e], nil })
	}
}

func readSequence(e ast.Expression, from keywords.SQLDialect, sql string, lines *[]int) sequenceRef {
	var r sequenceRef
	switch x := e.(type) {
	case *ast.Identifier:
		if (from != dOracle && from != dSnowflake) || x.Table == "" || x.Quoted || x.Quotes.Part(0) {
			return r
		}
		r.current = strings.EqualFold(x.Name, "CURRVAL")
		if !r.current && !strings.EqualFold(x.Name, "NEXTVAL") {
			return r
		}
		r.name, r.construct, r.pos = x.Table, strings.ToUpper(x.Name), x.Pos
		r.dots = x.NameDots() >> 1
		for i := 0; i < 4; i++ {
			if x.Quotes.Part(i + 1) {
				r.quote = r.quote.WithStyle('"').WithPart(i)
			}
		}
	case *ast.NextValueForExpression:
		if from != dMariaDB && from != dSQLServer {
			return r
		}
		r.name, r.quote, r.dots, r.pos = x.Sequence, x.SequenceQuote, x.SequenceDots(), x.Pos
		r.current = x.Previous
		r.construct = "NEXT VALUE FOR"
		if r.current {
			r.construct = "PREVIOUS VALUE FOR"
		}
	case *ast.FunctionCall:
		if from != dPostgres && from != dMariaDB {
			return r
		}
		r.current = from == dPostgres && builtin(x, "currval") || from == dMariaDB && builtin(x, "lastval")
		if !r.current && !builtin(x, "nextval") || quotedDateCall(x, sql, lines) {
			return r
		}
		r.construct, r.pos = x.Name+"()", x.Pos
		if len(x.Arguments) != 1 || x.Over != nil || x.Distinct || x.Filter != nil || len(x.OrderBy) > 0 || len(x.WithinGroup) > 0 {
			return r
		}
		if from == dPostgres {
			if text, ok := stringLiteral(x.Arguments[0]); ok {
				r.name, r.quote, r.dots = regclassName(text)
			}
		} else if id, ok := x.Arguments[0].(*ast.Identifier); ok {
			r.name, r.quote, r.dots = id.Name, id.Quotes, id.NameDots()
			if id.Table != "" {
				r.name = id.Table + "." + id.Name
			}
		}
	}
	return r
}

// PostgreSQL regclass input folds bare names to lower case. A dot inside
// double quotes belongs to the name. Only consume complete identifiers.
// https://www.postgresql.org/docs/current/datatype-oid.html
// https://www.postgresql.org/docs/current/sql-syntax-lexical.html
func regclassName(text string) (string, ast.NameQuote, ast.NameDots) {
	var parts []string
	var quote ast.NameQuote
	var dots ast.NameDots
	for {
		text = strings.TrimSpace(text)
		if text == "" || len(parts) == 2 {
			return "", 0, 0
		}
		quoted := text[0] == '"'
		var part string
		if quoted {
			var b strings.Builder
			text = text[1:]
			for {
				head, tail, ok := strings.Cut(text, "\"")
				if !ok {
					return "", 0, 0
				}
				b.WriteString(head)
				text = tail
				if !strings.HasPrefix(text, "\"") {
					break
				}
				b.WriteByte('"')
				text = text[1:]
			}
			part = b.String()
			quote = quote.WithStyle('"')
		} else {
			i := 0
			for i < len(text) && (isNameByte(text[i]) || text[i] == '$') {
				i++
			}
			if i == 0 || text[0] >= '0' && text[0] <= '9' || text[0] == '$' {
				return "", 0, 0
			}
			part, text = strings.ToLower(text[:i]), text[i:]
		}
		var ok bool
		dots, ok = dots.AppendPart(strings.Count(part, "."), quoted)
		if !ok || part == "" || strings.IndexByte(part, 0) >= 0 {
			return "", 0, 0
		}
		quote = quote.AppendPart(quoted)
		parts = append(parts, part)
		text = strings.TrimSpace(text)
		if text == "" {
			return strings.Join(parts, "."), quote, dots
		}
		if text[0] != '.' {
			return "", 0, 0
		}
		text = text[1:]
	}
}

func (r sequenceRef) key(from keywords.SQLDialect) string {
	parts, n := r.dots.Parts(r.name, r.quote)
	if n > len(parts) {
		return r.name
	}
	for i := range n {
		if !r.quote.Part(n-1-i) || from == dSQLServer || from == dMariaDB {
			if from == dOracle || from == dSnowflake {
				parts[i] = strings.ToUpper(parts[i])
			} else {
				parts[i] = strings.ToLower(parts[i])
			}
		}
	}
	return strings.Join(parts[:n], "\x00")
}

// Snowflake and SQL Server expose no current value in the session.
// https://docs.snowflake.com/en/user-guide/querying-sequences
// https://learn.microsoft.com/en-us/sql/t-sql/functions/next-value-for-transact-sql
// https://mariadb.com/docs/server/reference/sql-structure/sequences/sequence-functions/previous-value-for-sequence_name
func (r sequenceRef) expression(from, to keywords.SQLDialect) ast.Expression {
	switch to {
	case dPostgres:
		f := "nextval"
		if r.current {
			f = "currval"
		}
		name := ast.QuoteQualifiedNameDots(r.name, r.quote.WithStyle('"'), r.dots)
		return call(f, stringLiteralOf(name))
	case dOracle, dSnowflake:
		col := "NEXTVAL"
		if r.current {
			col = "CURRVAL"
		}
		id := &ast.Identifier{Table: r.name, Name: col, Quotes: r.quote.AppendPart(false), Pos: r.pos}
		id.SetNameDots(r.dots << 1)
		return id
	case dMariaDB:
		if r.current || from == dPostgres && plainName(r.name) && r.quote == 0 {
			f := "nextval"
			if r.current {
				f = "LASTVAL"
			}
			parts, n := r.dots.Parts(r.name, r.quote)
			id := &ast.Identifier{Name: parts[n-1], Table: strings.Join(parts[:n-1], "."), Quotes: r.quote}
			id.SetNameDots(r.dots)
			return call(f, id)
		}
	}
	x := &ast.NextValueForExpression{Sequence: r.name, SequenceQuote: r.quote, Pos: r.pos}
	x.SetSequenceDots(r.dots)
	return x
}
