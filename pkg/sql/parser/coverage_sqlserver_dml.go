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

func (p *Parser) parseSQLServerTargetHints(d *ast.DMLTargetFields) error {
	p.advance() // WITH
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( after WITH")
	}
	for {
		hint := p.wordAt(0)
		if !ast.IsSQLServerTargetHint(hint) {
			return p.expectedError("UPDATE or DELETE table hint")
		}
		d.TableHints = append(d.TableHints, hint)
		p.advance()
		if p.matchType(models.TokenTypeRParen) {
			return nil
		}
		// SQL Server also reads adjacent hints, a deprecated spelling.
		p.matchType(models.TokenTypeComma)
	}
}
