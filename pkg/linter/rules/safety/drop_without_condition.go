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

package safety

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// verbatimDropKinds are the DROP object kinds the parser keeps as verbatim
// utility statements that L013 also covers.
var verbatimDropKinds = map[string]bool{
	"SCHEMA": true, "SEQUENCE": true, "DOMAIN": true, "FUNCTION": true,
}

// DropWithoutConditionRule (L013) flags DROP TABLE/VIEW/INDEX/SCHEMA/SEQUENCE/
// DOMAIN/FUNCTION without IF EXISTS.
// Without IF EXISTS, a DROP on a non-existent object raises a fatal error in most databases.
type DropWithoutConditionRule struct{ linter.BaseRule }

// NewDropWithoutConditionRule creates a new L013 rule instance.
func NewDropWithoutConditionRule() *DropWithoutConditionRule {
	return &DropWithoutConditionRule{
		BaseRule: linter.NewBaseRule(
			"L013",
			"Drop Without IF EXISTS",
			"DROP statement is missing IF EXISTS, which causes errors on non-existent objects",
			linter.SeverityWarning,
			false,
		),
	}
}

// Check walks the AST for DROP statements without IF EXISTS at any nesting
// level. DROP rarely appears nested, but walking makes the rule consistent and
// catches edge cases like nested script blocks.
func (r *DropWithoutConditionRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.AST == nil {
		return nil, nil
	}
	var violations []linter.Violation
	for _, n := range ctx.Nodes() {
		switch drop := n.(type) {
		case *ast.DropStatement:
			if !drop.IfExists {
				objType := strings.ToUpper(drop.ObjectType)
				name := ""
				if len(drop.Names) > 0 {
					name = drop.Names[0]
				}
				violations = append(violations, linter.Violation{
					Rule:       r.ID(),
					RuleName:   r.Name(),
					Severity:   r.Severity(),
					Message:    "DROP " + objType + " " + name + " is missing IF EXISTS",
					Location:   linter.FirstLocation(drop.Pos),
					Suggestion: "Use DROP " + objType + " IF EXISTS " + name,
				})
			}
		case *ast.DropSequenceStatement:
			if !drop.IfExists {
				name := ""
				if drop.Name != nil {
					name = drop.Name.Name
				}
				violations = append(violations, linter.Violation{
					Rule:       r.ID(),
					RuleName:   r.Name(),
					Severity:   r.Severity(),
					Message:    "DROP SEQUENCE " + name + " is missing IF EXISTS",
					Location:   linter.FirstLocation(drop.Pos),
					Suggestion: "Use DROP SEQUENCE IF EXISTS " + name,
				})
			}
		case *ast.UtilityStatement:
			if v, ok := r.verbatimDrop(drop); ok {
				violations = append(violations, v)
			}
		}
	}
	return violations, nil
}

// verbatimDrop reports DROP SCHEMA / SEQUENCE / DOMAIN / FUNCTION statements,
// which the parser keeps as verbatim text, that lack IF EXISTS.
func (r *DropWithoutConditionRule) verbatimDrop(u *ast.UtilityStatement) (linter.Violation, bool) {
	kindWords := strings.Fields(u.Kind)
	if len(kindWords) != 2 || kindWords[0] != "DROP" || !verbatimDropKinds[kindWords[1]] {
		return linter.Violation{}, false
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.TokenizeString(u.Text)
	if err != nil || len(toks) <= 2 {
		return linter.Violation{}, false
	}
	rest := toks[2:]
	if len(rest) >= 2 && strings.EqualFold(rest[0].Token.Value, "IF") && strings.EqualFold(rest[1].Token.Value, "EXISTS") {
		return linter.Violation{}, false
	}
	// Name: the first name of the statement, qualified parts included.
	var name strings.Builder
	for i := 0; i < len(rest) && rest[i].Token.Type != 0; i++ {
		v := rest[i].Token.Value
		if name.Len() > 0 && v != "." && !strings.HasSuffix(name.String(), ".") {
			break
		}
		name.WriteString(v)
	}
	objType := kindWords[1]
	return linter.Violation{
		Rule:       r.ID(),
		RuleName:   r.Name(),
		Severity:   r.Severity(),
		Message:    "DROP " + objType + " " + name.String() + " is missing IF EXISTS",
		Location:   linter.FirstLocation(u.Pos),
		Suggestion: "Use DROP " + objType + " IF EXISTS " + name.String(),
	}, true
}

// Fix is a no-op: adding IF EXISTS requires careful SQL manipulation.
func (r *DropWithoutConditionRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
