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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) sqlServerTimerStartAt(i int) bool {
	return p.dialectTyped == dialect.SQLServer && p.conversationTimerHeadAt(i)
}

func (p *Parser) conversationTimerHeadAt(i int) bool {
	return p.utilityWord(i+1) == "CONVERSATION" && p.utilityWord(i+2) == "TIMER"
}

func (p *Parser) parseSQLServerConversationTimer() (ast.Statement, error) {
	first := p.currentLocation()
	p.advance() // BEGIN
	p.advance() // CONVERSATION
	p.advance() // TIMER
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before the conversation handle")
	}
	handle, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeRParen) || !p.isUnquotedWord("TIMEOUT") {
		return nil, p.expectedError(") TIMEOUT after the conversation handle")
	}
	p.advance()
	if !p.matchType(models.TokenTypeEq) {
		return nil, p.expectedError("= after TIMEOUT")
	}
	if _, ok := p.isPlainIntToken(); !ok && !p.isTableVariableAt(p.currentPos) {
		return nil, p.expectedError("integer or variable timeout")
	}
	timeout, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	return &ast.ConversationTimerStatement{
		StmtSpan:     ast.StmtSpan{Pos: first, End: p.tokens[p.currentPos-1].End},
		Conversation: handle,
		Timeout:      timeout,
	}, nil
}
