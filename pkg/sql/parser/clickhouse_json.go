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

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// Leave JSON paths and tuple element accesses out of a qualified name.
func (p *Parser) clickHouseValueAccess() bool {
	return p.IsClickHouse() && p.clickHouseValueAhead()
}

// clickHouseValueAhead is clickHouseValueAccess past its inline dialect test.
//
//go:noinline
func (p *Parser) clickHouseValueAhead() bool {
	switch p.peekTypeAt(1) {
	case models.TokenTypeColon, models.TokenTypeCaret, models.TokenTypeAtSign:
		return true
	case models.TokenTypeNumber:
		return p.tupleChainAhead()
	case models.TokenTypePlaceholder:
		v := p.peekToken().Token.Value
		return len(v) > 1 && v[0] == '@'
	default:
		return false
	}
}

// isClickHouseFloatWord reports whether the current token is the float
// literal nan or inf, not a function, a qualifier or a subscripted name.
func (p *Parser) isClickHouseFloatWord() bool {
	switch p.peekTypeAt(1) {
	case models.TokenTypeLParen, models.TokenTypePeriod, models.TokenTypeLBracket:
		return false
	}
	return p.isUnquotedWord("NAN") || p.isUnquotedWord("INF")
}
