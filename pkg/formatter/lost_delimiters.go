// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"errors"
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ErrUnpreservableName reports a name whose delimiters cannot be recorded
// (a delimited part that contains a dot in the name of an INSERT target or
// another name without ast.NameDots, or a name with too many dots or parts).
// Writing it back without the delimiters would silently change the name, so
// the checked format functions refuse the input.
var ErrUnpreservableName = errors.New("formatter: cannot preserve the delimiters of a name")

// CheckNameDelimiters returns ErrUnpreservableName, naming the first position
// in the source, when tree holds a name whose delimiters cannot be written
// back. It returns nil for a nil tree and for every ordinary name.
func CheckNameDelimiters(tree *ast.AST) error {
	loc, ok := tree.LostNameDelimiter()
	if !ok {
		return nil
	}
	return fmt.Errorf("%w: the name at line %d, column %d needs delimiters on a part that the formatter cannot record (a quoted part that contains a dot and sits next to other parts, or a name with too many dots or parts); input left unchanged",
		ErrUnpreservableName, loc.Line, loc.Column)
}
