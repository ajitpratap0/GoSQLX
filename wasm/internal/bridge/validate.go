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

package bridge

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// holdsNoStatements reports whether sql tokenizes to nothing but the
// end-of-input marker and empty statements: empty, whitespace-only,
// comment-only or lone-";" input. Such input is valid with zero statements, as
// in `gosqlx validate`. It is only consulted after parsing or validation
// failed, so valid input pays nothing.
func holdsNoStatements(sql string, dialect sqlkeywords.SQLDialect) bool {
	return emptyinput.HoldsNoStatements(sql, dialect)
}

// Validate checks SQL syntax in the selected playground dialect.
func Validate(sql, dialect string) error {
	d, err := Dialect(dialect)
	if err != nil {
		return err
	}
	if d == "" {
		err = gosqlx.Validate(sql)
	} else if perr := parser.ValidateWithDialect(sql, d); perr != nil {
		err = fmt.Errorf("%w: %w", gosqlx.ErrSyntax, perr)
	}
	if err != nil && holdsNoStatements(sql, d) {
		return nil
	}
	return err
}

// ValidateWithUnchecked is Validate plus UncheckedStatements from a single
// parse: the playground's validate call needs both for valid input, and
// calling them separately tokenizes and parses the same text twice.
//
// For every dialect except Oracle a successful Parse is a successful
// validation, because Validate runs the same deterministic tokenize and parse
// pipeline. Oracle is excluded: parser.ValidateWithDialect normalizes SQL*Plus
// execute lines ("/" alone on a line) from tokens only, while Parse also reads
// the source line, so "/ -- c" is division to Parse but an execute command to
// Validate and the two can disagree on valid input. Oracle, blank input, an
// unknown dialect and any parse failure take the Validate path unchanged, so
// the verdict, the error text and the no-statements handling stay
// byte-identical to Validate(sql, dialect) followed, when that returns nil, by
// UncheckedStatements(sql, dialect). (Input that fails to parse yet passes
// Validate, such as the Oracle case, parses up to three times; it is rare.)
func ValidateWithUnchecked(sql, dialect string) ([]ast.UncheckedStatement, error) {
	if d, derr := Dialect(dialect); derr == nil && d != sqlkeywords.DialectOracle && strings.TrimSpace(sql) != "" {
		if tree, err := Parse(sql, dialect); err == nil && tree != nil {
			defer ast.ReleaseAST(tree)
			return tree.UncheckedStatements(), nil
		}
	}
	if err := Validate(sql, dialect); err != nil {
		return nil, err
	}
	return UncheckedStatements(sql, dialect), nil
}

// UncheckedStatements lists the statements of valid sql that the parser kept
// as verbatim procedural text, so their syntax was not fully checked. It
// returns nil for blank or invalid sql.
func UncheckedStatements(sql, dialect string) []ast.UncheckedStatement {
	if strings.TrimSpace(sql) == "" {
		return nil
	}
	tree, err := Parse(sql, dialect)
	if err != nil || tree == nil {
		return nil
	}
	defer ast.ReleaseAST(tree)
	return tree.UncheckedStatements()
}
