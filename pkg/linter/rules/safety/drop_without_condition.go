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
	"github.com/ajitpratap0/GoSQLX/pkg/models"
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
	nodes := ctx.Nodes()
	var guarded map[ast.Node]struct{}
	for _, n := range nodes {
		conditional, ok := n.(*ast.IfStatement)
		if !ok {
			continue
		}
		for _, branch := range conditional.Branches {
			if branch == nil || !isDropExistenceGuard(branch.Condition) {
				continue
			}
			candidate := branch.Then
			if block, ok := candidate.(*ast.BlockStatement); ok {
				if block == nil || len(block.Body) == 0 {
					continue
				}
				candidate = block.Body[0]
			}
			if !isGuardableDrop(candidate) {
				continue
			}
			if guarded == nil {
				guarded = make(map[ast.Node]struct{})
			}
			guarded[candidate] = struct{}{}
		}
	}
	var violations []linter.Violation
	for _, n := range nodes {
		switch drop := n.(type) {
		case *ast.DropStatement:
			if _, ok := guarded[drop]; ok {
				continue
			}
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
			if _, ok := guarded[drop]; ok {
				continue
			}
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
			if _, ok := guarded[drop]; ok {
				continue
			}
			if v, ok := r.verbatimDrop(drop); ok {
				violations = append(violations, v)
			}
		}
	}
	return violations, nil
}

// isGuardableDrop reports whether stmt is a DROP that L013 would otherwise
// check: a typed DROP, DROP SEQUENCE, or a verbatim DROP SCHEMA / SEQUENCE /
// DOMAIN / FUNCTION.
func isGuardableDrop(stmt ast.Statement) bool {
	switch stmt := stmt.(type) {
	case *ast.DropStatement, *ast.DropSequenceStatement:
		return true
	case *ast.UtilityStatement:
		_, ok := dropKind(stmt.Kind)
		return ok
	default:
		return false
	}
}

// isDropExistenceGuard recognizes only a branch's direct positive existence
// condition. Compound conditions and NOT wrappers do not qualify.
func isDropExistenceGuard(condition ast.Expression) bool {
	switch condition := condition.(type) {
	case *ast.ExistsExpression:
		return condition != nil && condition.Subquery != nil
	case *ast.BinaryExpression:
		if condition == nil || !condition.Not || !strings.EqualFold(condition.Operator, "IS NULL") {
			return false
		}
		function, ok := condition.Left.(*ast.FunctionCall)
		return ok && function != nil && strings.EqualFold(function.Name, "OBJECT_ID")
	default:
		return false
	}
}

// dropKind returns the object kind of a utility statement kind that is
// exactly the two words "DROP <kind>" with <kind> in verbatimDropKinds. It
// does not allocate, unlike splitting the kind with strings.Fields.
func dropKind(kind string) (string, bool) {
	var words [2]string
	n := 0
	for w := range strings.FieldsSeq(kind) {
		if n == len(words) {
			return "", false
		}
		words[n] = w
		n++
	}
	if n != 2 || words[0] != "DROP" || !verbatimDropKinds[words[1]] {
		return "", false
	}
	return words[1], true
}

// verbatimDrop reports DROP SCHEMA / SEQUENCE / DOMAIN / FUNCTION statements,
// which the parser keeps as verbatim text, that lack IF EXISTS.
func (r *DropWithoutConditionRule) verbatimDrop(u *ast.UtilityStatement) (linter.Violation, bool) {
	objType, ok := dropKind(u.Kind)
	if !ok {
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
	// Names: every comma-separated (possibly qualified) name, as written in
	// the source so quoting is kept.
	lineStarts := []int{0}
	for i := 0; i < len(u.Text); i++ {
		if u.Text[i] == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	offset := func(l models.Location) (int, bool) {
		if l.Line < 1 || l.Line > len(lineStarts) || l.Column < 1 {
			return 0, false
		}
		o := lineStarts[l.Line-1] + l.Column - 1
		return o, o <= len(u.Text)
	}
	var names []string
	for i := 0; i < len(rest) && rest[i].Token.Type != models.TokenTypeEOF; {
		j := i + 1
		for j+1 < len(rest) && rest[j].Token.Value == "." && rest[j+1].Token.Type != models.TokenTypeEOF {
			j += 2
		}
		from, ok1 := offset(rest[i].Start)
		to, ok2 := offset(rest[j-1].End)
		if ok1 && ok2 && from < to {
			names = append(names, u.Text[from:to])
		} else {
			names = append(names, rest[i].Token.Value)
		}
		if j < len(rest) && rest[j].Token.Value == "," {
			i = j + 1
			continue
		}
		break
	}
	nameList := strings.Join(names, ", ")
	return linter.Violation{
		Rule:       r.ID(),
		RuleName:   r.Name(),
		Severity:   r.Severity(),
		Message:    "DROP " + objType + " " + nameList + " is missing IF EXISTS",
		Location:   linter.FirstLocation(u.Pos),
		Suggestion: "Use DROP " + objType + " IF EXISTS " + nameList,
	}, true
}

// Fix is a no-op: adding IF EXISTS requires careful SQL manipulation.
func (r *DropWithoutConditionRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
