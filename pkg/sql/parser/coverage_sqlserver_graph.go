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

// Ordinary MATCH calls and the existing fixed-length graph syntax stay on
// their current path. Only a top-level SHORTEST_PATH or LAST_NODE in MATCH
// needs graph grammar in place of the function argument grammar.
func (p *Parser) sqlServerGraphPathAhead() bool {
	depth := 0
	for i := p.currentPos; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
			if depth == 0 {
				return false
			}
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		default:
			if depth == 1 && p.tokenAt(i-p.currentPos+1).Token.Type == models.TokenTypeLParen {
				switch p.wordAt(i - p.currentPos) {
				case "SHORTEST_PATH", "LAST_NODE":
					return true
				}
			}
		}
	}
	return false
}

func (p *Parser) parseSQLServerGraphMatch(pos models.Location) (ast.Expression, error) {
	p.advance() // (
	m := &ast.SQLServerGraphMatch{Pos: pos}
	for {
		var pattern ast.SQLServerGraphPattern
		var err error
		if p.isUnquotedWord("SHORTEST_PATH") {
			pattern.Shortest, err = p.parseSQLServerShortestPath()
		} else {
			pattern.Path.First, err = p.parseSQLServerGraphNode()
			if err == nil {
				if pattern.Path.First.Last && p.matchType(models.TokenTypeEq) {
					pattern.EqualLast, err = p.parseSQLServerGraphNode()
					if err == nil && !pattern.EqualLast.Last {
						return nil, p.expectedError("LAST_NODE after =")
					}
				} else {
					pattern.Path.Hops, err = p.parseSQLServerGraphHops(false)
				}
			}
		}
		if err != nil {
			return nil, err
		}
		m.Patterns = append(m.Patterns, pattern)
		if !p.matchType(models.TokenTypeAnd) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after MATCH pattern")
	}
	return m, nil
}

func (p *Parser) parseSQLServerShortestPath() (*ast.SQLServerShortestPath, error) {
	p.advance() // SHORTEST_PATH
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after SHORTEST_PATH")
	}
	// The anchor can be before a group starting with an edge, or after
	// a group ending with an edge.
	s := &ast.SQLServerShortestPath{AnchorAfter: p.isType(models.TokenTypeLParen)}
	var err error
	if !s.AnchorAfter {
		if s.Anchor, err = p.parseSQLServerGraphNode(); err != nil {
			return nil, err
		}
	}
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before repeating graph path")
	}
	if s.AnchorAfter {
		if s.Repeat.First, err = p.parseSQLServerGraphNode(); err != nil {
			return nil, err
		}
	}
	if s.Repeat.Hops, err = p.parseSQLServerGraphHops(s.AnchorAfter); err != nil {
		return nil, err
	}
	if s.AnchorAfter && s.Repeat.Hops[len(s.Repeat.Hops)-1].To != nil {
		return nil, p.expectedError("a repeating graph path ending with an edge")
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after repeating graph path")
	}
	if !p.matchType(models.TokenTypePlus) {
		if !p.matchType(models.TokenTypeLBrace) {
			return nil, p.expectedError("+ or {1, n} after repeating graph path")
		}
		bound, ok := p.isPlainIntToken()
		if !ok || bound != 1 {
			return nil, p.expectedError("lower bound 1")
		}
		s.LowerBound = p.currentToken.Token.Value
		p.advance()
		if !p.matchType(models.TokenTypeComma) {
			return nil, p.expectedError(", before shortest path upper bound")
		}
		if bound, ok := p.isPlainIntToken(); !ok || bound < 1 {
			return nil, p.expectedError("positive shortest path upper bound")
		}
		if s.MaxHops, err = p.sqlServerPartitionNumber(); err != nil {
			return nil, err
		}
		if !p.matchType(models.TokenTypeRBrace) {
			return nil, p.expectedError("} after shortest path upper bound")
		}
	}
	if s.AnchorAfter {
		if s.Anchor, err = p.parseSQLServerGraphNode(); err != nil {
			return nil, err
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after SHORTEST_PATH")
	}
	return s, nil
}

func (p *Parser) parseSQLServerGraphHops(terminalEdge bool) ([]ast.SQLServerGraphHop, error) {
	var hops []ast.SQLServerGraphHop
	for {
		left := p.matchType(models.TokenTypeLt)
		if !p.matchType(models.TokenTypeMinus) || !p.matchType(models.TokenTypeLParen) {
			return nil, p.expectedError("-(edge)-> or <-(edge)-")
		}
		if !p.isOptionNameToken(0) {
			return nil, p.expectedError("edge alias")
		}
		hop := ast.SQLServerGraphHop{Edge: p.parseColumnName(), Reverse: left}
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after edge alias")
		}
		if left {
			if !p.matchType(models.TokenTypeMinus) {
				return nil, p.expectedError("- after reverse edge")
			}
		} else if !p.matchType(models.TokenTypeArrow) {
			return nil, p.expectedError("-> after forward edge")
		}
		if terminalEdge && p.isType(models.TokenTypeRParen) {
			return append(hops, hop), nil
		}
		var err error
		hop.To, err = p.parseSQLServerGraphNode()
		if err != nil {
			return nil, err
		}
		hops = append(hops, hop)
		if !p.isAnyType(models.TokenTypeMinus, models.TokenTypeLt) {
			return hops, nil
		}
	}
}

func (p *Parser) parseSQLServerGraphNode() (*ast.SQLServerGraphNode, error) {
	last := p.isUnquotedWord("LAST_NODE") && p.peekTypeAt(1) == models.TokenTypeLParen
	if last {
		p.advance()
		p.advance()
	}
	if !p.isOptionNameToken(0) {
		return nil, p.expectedError("node alias")
	}
	n := &ast.SQLServerGraphNode{Alias: p.parseColumnName(), Last: last}
	if last && !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after LAST_NODE alias")
	}
	return n, nil
}
