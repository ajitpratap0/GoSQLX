// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// UnsupportedConstructsError is returned when a transpile finds more than one
// construct the target cannot express. A single one is returned as an
// *UnsupportedConstructError.
//
// errors.As with an *UnsupportedConstructError finds the first of Errors.
//
// The list is what the checks could establish without guessing. A rewrite
// that fails ends the checks of its statement, and SQL the target's parser
// rejects is only found once every statement could be rewritten, so fixing
// the listed constructs can bring up others.
type UnsupportedConstructsError struct {
	// Target is the dialect that cannot express the constructs.
	Target keywords.SQLDialect
	// Errors holds the constructs, at least two, by statement and then by
	// position. Their Statement field is set.
	Errors []*UnsupportedConstructError
}

// maxListedRefusals is how many constructs Error writes out.
const maxListedRefusals = 20

// Error implements error. It writes one construct per line.
func (e *UnsupportedConstructsError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d constructs cannot be translated to %s:", len(e.Errors), e.Target)
	several := slices.ContainsFunc(e.Errors, func(x *UnsupportedConstructError) bool { return x.Statement != e.Errors[0].Statement })
	for i, x := range e.Errors {
		if i == maxListedRefusals {
			fmt.Fprintf(&b, "\n  - and %d more", len(e.Errors)-i)
			break
		}
		b.WriteString("\n  - ")
		if several && x.Statement > 0 {
			fmt.Fprintf(&b, "statement %d: ", x.Statement)
		}
		b.WriteString(x.Error())
	}
	return b.String()
}

// Unwrap returns the constructs for errors.Is and errors.As.
func (e *UnsupportedConstructsError) Unwrap() []error {
	errs := make([]error, len(e.Errors))
	for i, x := range e.Errors {
		errs[i] = x
	}
	return errs
}

// refusals collects the constructs one transpile call refuses.
type refusals struct {
	to   keywords.SQLDialect
	list []foundRefusal
}

// foundRefusal is an error (of any type, see refusal) and the index of the
// statement it refuses.
type foundRefusal struct {
	stmt int
	err  error
}

// add records err for statement i. An error that lists several constructs is
// recorded one by one.
func (r *refusals) add(i int, err error) {
	if several, ok := errors.AsType[*UnsupportedConstructsError](err); ok {
		for _, e := range several.Errors {
			r.add(i, e)
		}
		return
	}
	if several, ok := errors.AsType[rules.TypeErrors](err); ok {
		for _, e := range several {
			r.add(i, e)
		}
		return
	}
	r.list = append(r.list, foundRefusal{stmt: i, err: err})
}

func (r *refusals) any() bool { return len(r.list) > 0 }

// has reports whether statement i is refused.
func (r *refusals) has(i int) bool {
	return slices.ContainsFunc(r.list, func(f foundRefusal) bool { return f.stmt == i })
}

// statements returns the statements refused so far, or nil.
func (r *refusals) statements() map[int]bool {
	if len(r.list) == 0 {
		return nil
	}
	m := make(map[int]bool, len(r.list))
	for _, f := range r.list {
		m[f.stmt] = true
	}
	return m
}

// err returns what was refused: nil, the error of a single construct, or an
// UnsupportedConstructsError. Constructs are ordered by statement and then by
// position. A refusal that two stages repeat word for word is listed once.
// The position alone does not tell constructs apart: many clauses have only
// that of their statement.
func (r *refusals) err(tree *ast.AST) error {
	slices.SortStableFunc(r.list, func(a, b foundRefusal) int {
		switch {
		case a.stmt != b.stmt:
			return a.stmt - b.stmt
		case before(refusalPos(a.err), refusalPos(b.err)):
			return -1
		case before(refusalPos(b.err), refusalPos(a.err)):
			return 1
		}
		return 0
	})
	type key struct {
		stmt int
		pos  models.Location
		text string
	}
	seen := make(map[key]bool, len(r.list))
	kept := r.list[:0]
	for _, f := range r.list {
		k := key{stmt: f.stmt, pos: refusalPos(f.err), text: f.err.Error()}
		if !seen[k] {
			seen[k] = true
			kept = append(kept, f)
		}
	}
	r.list = kept
	switch len(r.list) {
	case 0:
		return nil
	case 1:
		return refusal(r.list[0].err, r.to)
	}
	all := &UnsupportedConstructsError{Target: r.to, Errors: make([]*UnsupportedConstructError, 0, len(r.list))}
	for _, f := range r.list {
		uc, _ := errors.AsType[*UnsupportedConstructError](refusal(f.err, r.to))
		e := *uc
		e.Statement = statementNumber(tree, f.stmt)
		all.Errors = append(all.Errors, &e)
	}
	return all
}

// or returns err, the failure of the whole output, unless the constructs of
// more than one statement were recorded.
func (r *refusals) or(tree *ast.AST, err error) error {
	if len(r.list) > 1 {
		return r.err(tree)
	}
	return err
}

// refusalPos returns the source position err names, or the zero Location.
func refusalPos(err error) models.Location {
	if uc, ok := errors.AsType[*UnsupportedConstructError](err); ok {
		return uc.Pos
	}
	return models.Location{}
}

// allFound returns nil, the one error of found, or all of them by position.
func allFound(found []*UnsupportedConstructError) error {
	switch len(found) {
	case 0:
		return nil
	case 1:
		return found[0]
	}
	found = slices.Clone(found)
	slices.SortStableFunc(found, func(a, b *UnsupportedConstructError) int {
		switch {
		case before(a.Pos, b.Pos):
			return -1
		case before(b.Pos, a.Pos):
			return 1
		}
		return 0
	})
	return &UnsupportedConstructsError{Target: found[0].Target, Errors: found}
}

// statementNumber returns the 1-based number of statement i. GO separators
// are not statements and have number 0.
func statementNumber(tree *ast.AST, i int) int {
	if _, ok := tree.Statements[i].(*ast.BatchSeparator); ok {
		return 0
	}
	n := 0
	for _, stmt := range tree.Statements[:i+1] {
		if _, ok := stmt.(*ast.BatchSeparator); !ok {
			n++
		}
	}
	return n
}

// statementAt returns the index of the statement that holds the source
// position pos: the last one that starts at or before it.
func statementAt(tree *ast.AST, pos models.Location) int {
	at := 0
	for i, start := range formatter.StatementPositions(tree) {
		if start.Line > 0 && !before(pos, start) {
			at = i
		}
	}
	return at
}

// checkOutputs renders each statement that is not refused on its own and
// records the ones whose output the target rejects, so that one bad statement
// does not hide the next. Their positions would be in SQL the caller never
// sees, so they have none.
func checkOutputs(tree *ast.AST, from, to keywords.SQLDialect, refused *refusals) {
	if from == to || to == "" || to == keywords.DialectGeneric || len(tree.Statements) < 2 {
		return
	}
	style := ast.CompactStyle()
	style.Dialect = string(to)
	for i, stmt := range tree.Statements {
		if _, sep := stmt.(*ast.BatchSeparator); sep || refused.has(i) {
			continue
		}
		out, err := formatter.FormatASTChecked(&ast.AST{Statements: []ast.Statement{stmt}}, style)
		if err != nil {
			refused.add(i, err)
			continue
		}
		if to == keywords.DialectBigQuery {
			if err := checkBigQueryNames(out); err != nil {
				refused.add(i, err)
				continue
			}
		}
		if err := verifyTarget(out, to); err != nil {
			if uc, ok := errors.AsType[*UnsupportedConstructError](err); ok {
				uc.Pos = models.Location{}
			}
			refused.add(i, err)
		}
	}
}
