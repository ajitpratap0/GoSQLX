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

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// checkEnginePredicates refuses the engine-specific predicates the target does
// not have. The parser accepts them in their own dialects (and in the generic
// one), and the formatter would write them back unchanged, which for another
// engine is invalid SQL; no rewrite exists for them, so the conversion fails
// rather than emit it. Converting a dialect to itself changes nothing and is
// not checked.
// The return value tells the call stage to rewrite PostgreSQL array comparisons.
func checkEnginePredicates(stmt ast.Statement, from, to keywords.SQLDialect, index int, refused *refusals) bool {
	var array bool
	ast.Inspect(stmt, func(n ast.Node) bool {
		if _, ok := n.(*ast.AnyAllExpression); ok && from == dPostgres {
			array = true
		}
		if err := enginePredicateError(n, from, to); err != nil {
			refused.add(index, err)
		}
		return true
	})
	return array
}

// predicateCheckNeeded is the cheap source-byte screen in front of
// checkEnginePredicates: false positives cost one tree walk, a false negative
// would let a predicate through, so it lists every word the nodes are parsed
// from. ClickHouse's IN without parentheses has no distinguishing word, so a
// ClickHouse source is always walked.
func predicateCheckNeeded(sql string, from, to keywords.SQLDialect) bool {
	if from == to || to == keywords.DialectGeneric || to == keywords.DialectUnknown {
		return false
	}
	if from == keywords.DialectClickHouse {
		return true
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			i++
			continue
		}
		j := i + 1
		for j < len(sql) && (sql[j] >= 'a' && sql[j] <= 'z' || sql[j] >= 'A' && sql[j] <= 'Z' || sql[j] == '_' || sql[j] >= '0' && sql[j] <= '9') {
			j++
		}
		if isPredicateWord(sql[i:j]) {
			return true
		}
		i = j
	}
	return false
}

// predicateWords are the words of the constructs enginePredicateError refuses.
var predicateWords = [...]string{
	"NORMALIZED", "SYMMETRIC", "ASYMMETRIC", "NAN", "INFINITE", "JSON", "CURRENT", "MEMBER",
	"OVERLAPS", "OPERATOR", "ANY", "SOME", "ALL", "GLOBAL",
}

func isPredicateWord(w string) bool {
	if len(w) < 3 || len(w) > 10 {
		return false
	}
	for _, p := range predicateWords {
		if len(p) == len(w) && strings.EqualFold(p, w) {
			return true
		}
	}
	return false
}

func enginePredicateError(n ast.Node, from, to keywords.SQLDialect) error {
	pg := to == keywords.DialectPostgreSQL
	oracle := to == keywords.DialectOracle
	switch e := n.(type) {
	case *ast.BetweenExpression:
		if e.Symmetry != "" && !pg {
			return unsupportedPredicate("BETWEEN "+e.Symmetry, to)
		}
	case *ast.IsPredicateExpression:
		return isPredicateError(e, to)
	case *ast.CurrentOfExpression:
		if e.Global && to != keywords.DialectSQLServer {
			return unsupportedPredicate("WHERE CURRENT OF GLOBAL cursor", to)
		}
		if !pg && !oracle && to != keywords.DialectSQLServer {
			return unsupportedPredicate("WHERE CURRENT OF cursor", to)
		}
	case *ast.AnyAllExpression:
		if len(e.List) > 0 && !oracle {
			return unsupportedPredicate(e.TokenLiteral()+" (expression list)", to)
		}
	case *ast.InExpression:
		if from == keywords.DialectClickHouse && to != keywords.DialectClickHouse && e.Bare {
			return unsupportedPredicate("IN without parentheses", to)
		}
	case *ast.BinaryExpression:
		switch {
		case e.Operator == "OVERLAPS" && !pg:
			return unsupportedPredicate("OVERLAPS", to)
		case e.Operator == "MEMBER OF" && to != keywords.DialectMySQL:
			return unsupportedPredicate("MEMBER OF", to)
		case strings.HasPrefix(e.Operator, "OPERATOR(") && !pg:
			return unsupportedPredicate("OPERATOR(schema.op)", to)
		}
	}
	return nil
}

func isPredicateError(e *ast.IsPredicateExpression, to keywords.SQLDialect) error {
	switch {
	case strings.HasSuffix(e.Predicate, "NORMALIZED") && to != dPostgres:
		return unsupportedPredicate("IS "+e.Predicate, to)
	case e.Predicate == "NAN" || e.Predicate == "INFINITE":
		if to != keywords.DialectOracle {
			return unsupportedPredicate("IS "+e.Predicate, to)
		}
	case strings.HasPrefix(e.Predicate, "JSON"):
		if to != keywords.DialectOracle && to != keywords.DialectPostgreSQL {
			return unsupportedPredicate("IS JSON", to)
		}
		// FORMAT JSON, STRICT, LAX and ALLOW/DISALLOW SCALARS are Oracle's.
		if to == keywords.DialectPostgreSQL && (strings.Contains(e.Predicate, "FORMAT") ||
			strings.Contains(e.Predicate, "STRICT") || strings.Contains(e.Predicate, "LAX") ||
			strings.Contains(e.Predicate, "SCALARS")) {
			return unsupportedPredicate("IS JSON with Oracle options", to)
		}
	}
	return nil
}

func unsupportedPredicate(what string, to keywords.SQLDialect) error {
	return fmt.Errorf("%s cannot be transpiled to %s", what, to)
}
