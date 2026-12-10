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
)

// DropWithoutConditionRule (L013) flags DROP TABLE/VIEW/INDEX without IF EXISTS.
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
			switch candidate.(type) {
			case *ast.DropStatement, *ast.DropSequenceStatement:
				if guarded == nil {
					guarded = make(map[ast.Node]struct{})
				}
				guarded[candidate] = struct{}{}
			}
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
					Location:   models.Location{Line: 1, Column: 1},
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
					Location:   drop.Pos,
					Suggestion: "Use DROP SEQUENCE IF EXISTS " + name,
				})
			}
		}
	}
	return violations, nil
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

// Fix is a no-op: adding IF EXISTS requires careful SQL manipulation.
func (r *DropWithoutConditionRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
