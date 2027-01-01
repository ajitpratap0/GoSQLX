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

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseSQLServerWith() (*ast.WithPrefix, error) {
	x := &ast.WithPrefix{}
	context := p.isUnquotedWord("CHANGE_TRACKING_CONTEXT")
	p.advance()
	p.advance()
	if context {
		e, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		x.ChangeTrackingContext = e
	} else {
		for {
			def := p.matchType(models.TokenTypeDefault)
			if !p.isStringLiteral() {
				return nil, p.expectedError("namespace URI")
			}
			e, err := p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
			ns := ast.XMLNamespace{URI: e}
			if !def {
				if !p.matchType(models.TokenTypeAs) || !p.isWordToken() {
					return nil, p.expectedError("AS namespace prefix")
				}
				ns.Prefix, ns.PrefixQuote = p.currentToken.Token.Value, p.currentNameQuote()
				p.advance()
			}
			x.XMLNamespaces = append(x.XMLNamespaces, ns)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	return x, nil
}

func (p *Parser) parseSQLServerWrite(col ast.Expression) (ast.UpdateExpression, error) {
	var u ast.UpdateExpression
	if _, ok := col.(*ast.Identifier); !ok {
		return u, p.expectedError("column before .WRITE")
	}
	p.advance() // .
	p.advance() // WRITE
	args, err := p.parseParenExprList()
	if err != nil {
		return u, err
	}
	if len(args) != 3 {
		return u, p.expectedError("three arguments to WRITE")
	}
	u.Column = col
	u.Value = &ast.WriteExpression{Data: args[0], Offset: args[1], Length: args[2]}
	return u, nil
}

func (p *Parser) isWriteSuffix() bool {
	return p.isType(models.TokenTypePeriod) && p.IsSQLServer() && p.peekTypeAt(2) == models.TokenTypeLParen && p.peekValueIs(1, "WRITE") && p.wordAt(1) == "WRITE"
}

func (p *Parser) parseSQLServerPartitions(t *ast.TruncateStatement) error {
	p.advance()
	p.advance()
	if !p.isUnquotedWord("PARTITIONS") {
		return p.expectedError("PARTITIONS")
	}
	p.advance()
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("(")
	}
	for {
		var r ast.PartitionRange
		var err error
		if r.Start, err = p.sqlServerPartitionNumber(); err != nil {
			return err
		}
		if p.matchType(models.TokenTypeTo) {
			if r.End, err = p.sqlServerPartitionNumber(); err != nil {
				return err
			}
		}
		t.Partitions = append(t.Partitions, r)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	for range 2 { // the list and the WITH option
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(")")
		}
	}
	return nil
}

func (p *Parser) sqlServerPartitionNumber() (*ast.LiteralValue, error) {
	if !p.isNumericLiteral() || !isDecimalDigitString(p.currentToken.Token.Value) {
		return nil, p.expectedError("partition number")
	}
	e, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	v, ok := e.(*ast.LiteralValue)
	if !ok {
		return nil, p.expectedError("partition number")
	}
	return v, nil
}

func (p *Parser) sqlServerJSONNullClause() bool {
	return (p.isUnquotedWord("ABSENT") || p.isType(models.TokenTypeNull)) && p.peekTypeAt(1) == models.TokenTypeOn && p.peekTypeAt(2) == models.TokenTypeNull
}

func (p *Parser) parseChangeTable(name string) (*ast.FunctionCall, error) {
	p.advance()
	table, err := p.parseAssignmentColumn()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeComma) {
		return nil, p.expectedError(", before sync version")
	}
	version, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	args := []ast.Expression{&ast.KeywordArgument{Keyword: "CHANGES", Value: table}, version}
	if p.matchType(models.TokenTypeComma) {
		if !p.takeWords("FORCESEEK") {
			return nil, p.expectedError("FORCESEEK")
		}
		args = append(args, &ast.KeywordArgument{Keyword: "FORCESEEK", Comma: true})
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	return &ast.FunctionCall{Name: name, Arguments: args}, nil
}

func (p *Parser) parseOpenXMLColumns(ref *ast.TableReference) error {
	f := ref.TableFunc
	if f == nil || !p.isType(models.TokenTypeWith) || p.peekTypeAt(1) != models.TokenTypeLParen || !p.IsSQLServer() || !equalsUpper(f.Name, "OPENXML") {
		return nil
	}
	// WITH (table_name) supplies the entire schema from a named table.
	// Leave existing table hints with arguments on the hint path.
	switch p.peekTypeAt(3) {
	case models.TokenTypeComma, models.TokenTypeEq, models.TokenTypeLParen:
		return nil
	case models.TokenTypePeriod, models.TokenTypeRParen:
		p.advance()
		p.advance()
		table, err := p.parseAssignmentColumn()
		if err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(") after OPENXML table name")
		}
		f.EnsureExtras().OpenXMLTable = table
		return nil
	}
	p.advance()
	p.advance()
	x := f.EnsureExtras()
	for {
		c := ast.OpenXMLColumn{Name: p.parseColumnName()}
		if c.Name == nil {
			return p.expectedError("OPENXML column name")
		}
		var err error
		if c.Type, err = p.parseDataType(); err != nil {
			return err
		}
		if p.isStringLiteral() {
			c.Pattern = p.parseStringLiteralExpr()
		}
		x.OpenXML = append(x.OpenXML, c)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after OPENXML schema")
	}
	return nil
}

func (p *Parser) isDropContinuation(ops []ast.AlterOperation) bool {
	if len(ops) == 0 {
		return false
	}
	op, ok := ops[len(ops)-1].(*ast.AlterTableOperation)
	return ok && (op.Type == ast.DropColumn || op.Type == ast.DropConstraint) && (p.isUnquotedWord("COLUMN") || p.isUnquotedWord("CONSTRAINT"))
}

func (p *Parser) parseFulltextKey(s *ast.CreateIndexStatement) error {
	if !p.takeWords("KEY", "INDEX") {
		return p.expectedError("KEY INDEX")
	}
	x := &ast.FulltextIndexOptions{}
	s.Fulltext = x
	var err error
	if x.Key, err = p.parseAssignmentColumn(); err != nil {
		return err
	}
	if p.matchType(models.TokenTypeOn) {
		if x.Catalog, err = p.parseAssignmentColumn(); err != nil {
			return err
		}
	}
	if p.takeWords("WITH", "CHANGE_TRACKING") {
		x.Equals = p.matchType(models.TokenTypeEq)
		switch p.wordAt(0) {
		case "AUTO", "MANUAL", "OFF":
			x.ChangeTracking = p.wordAt(0)
			p.advance()
		default:
			return p.expectedError("AUTO, MANUAL or OFF after CHANGE_TRACKING")
		}
	}
	return nil
}

// SQL Server key and certificate names are single identifiers. Store both
// names in the statement so OPEN and CLOSE need no separate name objects.
func (p *Parser) sqlServerKeyName() (ast.Identifier, error) {
	if !p.isWordToken() {
		return ast.Identifier{}, p.expectedError("key or certificate name")
	}
	q := p.currentIdentQuote()
	id := ast.Identifier{Name: p.currentToken.Token.Value, Pos: p.currentLocation(), Quoted: q == '"', QuoteStyle: q, Quotes: p.aliasNameQuote()}
	p.advance()
	return id, nil
}

func (p *Parser) parseSymmetricKey(action string) (ast.Statement, error) {
	if action != "CREATE" {
		p.advance()
	}
	if !p.takeWords("SYMMETRIC", "KEY") {
		return nil, p.expectedError("SYMMETRIC KEY")
	}
	s := &ast.SymmetricKeyStatement{Action: action}
	var err error
	if s.Name, err = p.sqlServerKeyName(); err != nil {
		return nil, err
	}
	switch action {
	case "CLOSE":
		return s, nil
	case "CREATE":
		if p.takeWords("AUTHORIZATION") {
			if s.Owner, err = p.parseAssignmentColumn(); err != nil {
				return nil, err
			}
		}
		if !p.takeWords("WITH", "ALGORITHM") || !p.matchType(models.TokenTypeEq) || p.wordAt(0) == "" {
			return nil, p.expectedError("WITH ALGORITHM = algorithm")
		}
		s.Algorithm = p.wordAt(0)
		p.advance()
		if !p.takeWords("ENCRYPTION", "BY") {
			return nil, p.expectedError("ENCRYPTION BY")
		}
	case "OPEN":
		if !p.takeWords("DECRYPTION", "BY") {
			return nil, p.expectedError("DECRYPTION BY")
		}
	}
	switch {
	case p.takeWords("CERTIFICATE"):
		s.Protection = "CERTIFICATE"
	case p.takeWords("ASYMMETRIC", "KEY"):
		s.Protection = "ASYMMETRIC KEY"
	case p.takeWords("SYMMETRIC", "KEY"):
		s.Protection = "SYMMETRIC KEY"
	case p.takeWords("PASSWORD"):
		s.Protection = "PASSWORD"
		if !p.matchType(models.TokenTypeEq) || !p.isStringLiteral() {
			return nil, p.expectedError("= password literal")
		}
		s.Password = p.parseStringLiteralExpr()
		return s, nil
	default:
		return nil, p.expectedError("certificate, key or password")
	}
	s.Protector, err = p.sqlServerKeyName()
	if err == nil && action == "OPEN" && (s.Protection == "CERTIFICATE" || s.Protection == "ASYMMETRIC KEY") && p.takeWords("WITH", "PASSWORD") {
		if !p.matchType(models.TokenTypeEq) || !p.isStringLiteral() {
			return nil, p.expectedError("= password literal")
		}
		s.Password = p.parseStringLiteralExpr()
	}
	return s, err
}

func (p *Parser) parseBrokerSend() (ast.Statement, error) {
	if !p.takeWords("SEND", "ON", "CONVERSATION") {
		return nil, p.expectedError("SEND ON CONVERSATION")
	}
	s := &ast.SendStatement{}
	var err error
	if !p.isType(models.TokenTypePlaceholder) {
		return nil, p.expectedError("conversation handle")
	}
	if s.Conversation, err = p.parsePrimaryExpression(); err != nil {
		return nil, err
	}
	if p.takeWords("MESSAGE", "TYPE") {
		if s.MessageType, err = p.parseAssignmentColumn(); err != nil {
			return nil, err
		}
	}
	if p.matchType(models.TokenTypeLParen) {
		if s.Body, err = p.parseExpression(); err != nil {
			return nil, err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after message")
		}
	}
	return s, nil
}

func (p *Parser) parseBrokerReceive() (ast.Statement, error) {
	p.advance()
	s := &ast.ReceiveStatement{}
	var err error
	if s.Top, err = p.parseTopClause(); err != nil {
		return nil, err
	}
	if top := s.Top; top != nil && (!top.Parenthesized || top.WithTies || top.IsPercent) {
		return nil, p.expectedError("RECEIVE TOP (count)")
	}
	if s.Columns, err = p.parseSelectColumnList(); err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeFrom) {
		return nil, p.expectedError("FROM queue")
	}
	if s.Queue, err = p.parseAssignmentColumn(); err != nil {
		return nil, err
	}
	if p.matchType(models.TokenTypeInto) {
		if !p.isType(models.TokenTypePlaceholder) {
			return nil, p.expectedError("table variable")
		}
		if s.Into, err = p.parsePrimaryExpression(); err != nil {
			return nil, err
		}
	}
	if p.matchType(models.TokenTypeWhere) {
		s.Where, err = p.parseExpression()
	}
	return s, err
}

// VECTOR_SEARCH uses = for its named arguments. Parse each expression once
// in the usual argument loop, including when a value is another function.
func (p *Parser) isVectorArgument() bool {
	if p.peekTypeAt(1) != models.TokenTypeEq {
		return false
	}
	switch p.wordAt(0) {
	case "TABLE", "COLUMN", "SIMILAR_TO", "METRIC", "TOP_N":
		return true
	}
	return false
}

func (p *Parser) parseVectorArgument() (ast.Expression, error) {
	key := p.wordAt(0)
	arg := &ast.NamedArgument{Name: key, Bare: true, Equals: true, Pos: p.currentLocation()}
	p.advance()
	p.advance()
	var err error
	arg.Value, err = p.parseExpression()
	if err != nil {
		return nil, err
	}
	if key == "TABLE" && (p.isType(models.TokenTypeAs) || p.isTableAliasToken()) {
		bare := !p.matchType(models.TokenTypeAs)
		if !p.isAliasAfterAS() {
			return nil, p.expectedError("table alias")
		}
		arg.Value = &ast.AliasedExpression{Expr: arg.Value, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote(), AliasBare: bare}
		p.advance()
	}
	return arg, nil
}

func (p *Parser) sqlServerRowset(r *ast.TableReference) bool {
	return r.SQLServerSource() != nil || r.Modifiers != nil && r.Modifiers.ForPath ||
		r.TableFunc != nil && p.IsSQLServer() && (equalsUpper(r.TableFunc.Name, "CHANGETABLE") || equalsUpper(r.TableFunc.Name, "OPENXML") || equalsUpper(r.TableFunc.Name, "VECTOR_SEARCH"))
}

// Dispatch before the cursor utility parser, which otherwise consumes
// OPEN and CLOSE SYMMETRIC KEY as opaque cursor operations.
func (p *Parser) parseSQLServerCommand() (ast.Statement, error) {
	if (p.isUnquotedWord("OPEN") || p.isUnquotedWord("CLOSE")) && p.peekValueIs(1, "SYMMETRIC") && p.peekValueIs(2, "KEY") {
		if p.IsSQLServer() {
			// OPEN/CLOSE also introduce existing cursor utility statements.
			start, mark := p.currentPos, p.exprDrawMark()
			if s, err := p.parseSymmetricKey(p.wordAt(0)); err == nil {
				return s, nil
			}
			p.releaseDroppedDraws(mark)
			p.seek(start)
		}
		return nil, nil
	}
	if p.isUnquotedWord("BEGIN") && p.conversationTimerHeadAt(p.currentPos) {
		if !p.IsSQLServer() {
			return nil, p.expectedError("SQL Server BEGIN CONVERSATION TIMER")
		}
		return p.parseSQLServerConversationTimer()
	}
	if p.IsSQLServer() {
		switch {
		case p.isUnquotedWord("COPY") && p.peekTypeAt(1) == models.TokenTypeInto && p.sqlServerCopySourceAhead():
			return p.parseSQLServerCopy()
		case p.isUnquotedWord("SEND") && p.peekValueIs(1, "ON"):
			return p.parseBrokerSend()
		case p.isUnquotedWord("RECEIVE"):
			return p.parseBrokerReceive()
		}
	}
	return nil, nil
}

func (p *Parser) parseMergeTop() (*ast.TopClause, error) {
	top, err := p.parseTopClause()
	if err != nil {
		return nil, err
	}
	if top == nil || !top.Parenthesized || top.WithTies {
		return nil, p.expectedError("MERGE TOP (count) [PERCENT]")
	}
	return top, nil
}

func (p *Parser) isSQLServerWithPrefix() bool {
	if p.peekTypeAt(1) != models.TokenTypeLParen {
		return false
	}
	switch {
	case p.isUnquotedWord("XMLNAMESPACES"):
		return p.peekTypeAt(2) == models.TokenTypeDefault || p.peekTypeAt(2) == models.TokenTypeString || p.peekTypeAt(2) == models.TokenTypeSingleQuotedString
	case p.isUnquotedWord("CHANGE_TRACKING_CONTEXT"):
		return p.peekTypeAt(2) == models.TokenTypePlaceholder || p.peekTypeAt(2) == models.TokenTypeNumber
	}
	return false
}

// isChangeTableCall reports whether the current token opens the argument of
// CHANGETABLE(CHANGES t, version).
//
//go:noinline
func (p *Parser) isChangeTableCall(funcName string) bool {
	if !equalsUpper(funcName, "CHANGETABLE") || !p.isUnquotedWord("CHANGES") {
		return false
	}
	next := p.peekTypeAt(2)
	return (next == models.TokenTypeComma || next == models.TokenTypePeriod) && p.isOptionNameToken(1)
}
