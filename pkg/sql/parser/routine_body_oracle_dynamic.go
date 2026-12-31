// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func (r *routineParser) oracleForallImmediate(s *ast.ProcedureStatement, index string) bool {
	r.advance() // EXECUTE
	if !r.acceptWords("IMMEDIATE") {
		return false
	}
	start := r.currentPos
	if !r.operand(s) {
		return false
	}
	sqlEnd := r.currentPos
	if !r.acceptWords("USING") || !r.oracleForallUsing(s, index) {
		return false
	}
	if (r.acceptWords("RETURNING") || r.acceptWords("RETURN")) && !r.oracleInto(s) {
		return false
	}
	if !r.atEnd() {
		return false
	}
	if sqlEnd == start+1 && r.isStringAt(start) {
		var ok bool
		s.Query, ok = r.oracleForallLiteralDML(r.tokens[start])
		return ok
	}
	return true
}

// FORALL binds collection elements directly. A call on an element or an
// arithmetic expression involving one cannot serve as a USING operand.
func (r *routineParser) oracleForallUsing(s *ast.ProcedureStatement, index string) bool {
	for {
		r.acceptWords("IN")
		end := r.nameEnd(r.currentPos)
		if end == r.currentPos || r.tokens[end].Token.Type != models.TokenTypeLParen {
			return false
		}
		base, ok := r.oracleIndexedBase(end)
		if !ok {
			return false
		}
		subscript, ok := r.oracleCollectionIndex()
		if !ok {
			return false
		}
		i, ok := subscript.(*ast.Identifier)
		if !ok || i.Table != "" || !strings.EqualFold(i.Name, index) {
			return false
		}
		s.Exprs = append(s.Exprs, &ast.ArraySubscriptExpression{Array: base, Indices: []ast.Expression{subscript}})
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

// Literal dynamic DML can be inspected using the same SQL grammar as a
// static FORALL body. The surrounding EXECUTE IMMEDIATE still renders its
// original text, with the SQL literal and USING clause intact.
func (r *routineParser) oracleForallLiteralDML(literal models.TokenWithSpan) (ast.Statement, bool) {
	tk := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tk)
	tk.SetDialect(keywords.DialectOracle)
	var tokens []models.TokenWithSpan
	var err error
	if r.ctx == nil {
		tokens, err = tk.TokenizeString(literal.Token.Value)
	} else {
		tokens, err = tk.TokenizeStringContext(r.ctx, literal.Token.Value)
	}
	if err != nil {
		return nil, false
	}
	routineLiteralPositions(tokens, literal, false)
	p := GetParser()
	defer PutParser(p)
	p.ApplyOptions(WithDialect(r.Dialect()))
	p.tokens = p.preprocess(tokens)
	p.depth, p.ctx = r.depth, r.ctx
	p.seek(0)
	switch p.wordAt(0) {
	case "INSERT", "UPDATE", "DELETE", "MERGE":
		inner := routineParser{Parser: p}
		stmt, ok := inner.statementTo(inner.viewEndIndex())
		r.pooledDraws += p.pooledDraws
		return stmt, ok
	}
	return nil, false
}
