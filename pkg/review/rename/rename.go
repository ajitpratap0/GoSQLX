// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package rename previews physical column renames in simple SELECT queries.
package rename

import (
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/review/internal/sqlshape"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

var (
	plain      = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]{0,62}$`)
	errBinding = errors.New("rename: unsupported SELECT or incomplete binding")
	errSpan    = errors.New("rename: cannot safely edit column span")
)

// Preview returns query with references to table.oldName renamed to newName.
// It accepts simple unquoted names and an optional schema prefix on table.
// Bare tables must exist in the default schema. Computed projections that
// reference the renamed column need an explicit alias to preserve their label.
// If only newName exists, already valid queries are returned unchanged.
// The caller retains the original catalog. On error the result is query.
func Preview(query string, cat *schema.Catalog, table, oldName, newName string) (string, error) {
	after, target, err := renamed(cat, table, oldName, newName)
	if err != nil {
		return query, err
	}
	before, refs, err := analyze(query, cat)
	if err != nil {
		return query, err
	}
	for _, out := range before.Outputs {
		// The engine can derive an unnamed expression's label from its SQL.
		if out.Name == "" && slices.Contains(out.Inputs, target) {
			return query, errors.New("rename: alias the affected expression to preserve its output label")
		}
	}
	var edits []reference
	for i, r := range refs {
		if before.columns[i] == target {
			edits = append(edits, r)
		}
	}
	candidate, err := rewrite(query, edits, newName)
	if err != nil {
		return query, err
	}
	got, _, err := analyze(candidate, after)
	if err != nil {
		return query, err
	}
	// Translate only the intended physical inputs. Compare labels, clause
	// boundaries and individual occurrences, even for an unchanged query.
	translate := func(inputs []gosqlx.QualifiedName) {
		for i, input := range inputs {
			if input == target {
				inputs[i].Name = newName
			}
		}
	}
	translate(before.columns)
	for _, out := range before.Outputs {
		translate(out.Inputs)
	}
	for _, on := range before.JoinOn {
		translate(on.Inputs)
	}
	if before.Where != nil {
		translate(before.Where.Inputs)
	}
	if !reflect.DeepEqual(before, got) {
		return query, errors.New("rename: bindings or output labels changed")
	}
	return candidate, nil
}

func safeName(name string) bool {
	if !plain.MatchString(name) || sqlshape.ValueFunction(name) || tokenizer.IsKeyword(name) || ast.IsReservedNameWord(name) {
		return false
	}
	// The token lookup omits words such as WINDOW and RETURNING that
	// can still be reserved in a column position.
	for _, list := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS, keywords.POSTGRESQL_SPECIFIC} {
		for _, word := range list {
			if word.Reserved && strings.EqualFold(word.Word, name) {
				return false
			}
		}
	}
	return true
}

// A miss in the default schema must never redirect an edit to another
// schema, even when Catalog.ResolveTable would find just one match there.
func lookup(cat *schema.Catalog, table string) (*schema.Schema, *schema.Table) {
	owner, name, qualified := strings.Cut(table, ".")
	var s *schema.Schema
	if qualified {
		s, _ = cat.GetSchema(owner)
	} else {
		s, _ = cat.GetDefaultSchema()
		name = table
	}
	if s == nil {
		return nil, nil
	}
	t, _ := s.GetTable(name)
	return s, t
}

func renamed(cat *schema.Catalog, table, old, next string) (*schema.Catalog, gosqlx.QualifiedName, error) {
	var target gosqlx.QualifiedName
	if cat == nil {
		return nil, target, errBinding
	}
	first, second, qualified := strings.Cut(table, ".")
	if !safeName(first) || !safeName(old) || !safeName(next) || qualified && !safeName(second) {
		return nil, target, errors.New("rename: invalid or reserved name")
	}
	for _, s := range cat.Schemas {
		if s == nil {
			return nil, target, errBinding
		}
	}
	s, t := lookup(cat, table)
	if t == nil {
		return nil, target, errors.New("rename: unknown table")
	}
	col, ok := t.GetColumn(old)
	if !ok {
		if existing, found := t.GetColumn(next); found && existing != nil {
			// A second pass over an applied rename must still validate
			// every reference and reject any stale query or unsafe span.
			return cat, target, nil
		}
	}
	if !ok || col == nil {
		return nil, target, errors.New("rename: unknown column")
	}
	if _, exists := t.GetColumn(next); exists {
		return nil, target, errors.New("rename: column already exists")
	}
	// Copy just the path to the changed column. Tracing borrows all other data.
	c, ns, nt, nc := *cat, *s, *t, *col
	c.Schemas, ns.Tables, nt.Columns = maps.Clone(cat.Schemas), maps.Clone(s.Tables), maps.Clone(t.Columns)
	delete(nt.Columns, strings.ToLower(old))
	nc.Name = next
	nt.AddColumn(&nc)
	ns.AddTable(&nt)
	c.AddSchema(&ns)
	return &c, gosqlx.QualifiedName{Schema: s.Name, Table: t.Name, Name: col.Name}, nil
}

type bindings struct {
	schema.SelectDependencies
	columns []gosqlx.QualifiedName
}

type reference struct {
	pos             models.Location
	qualifier, name string
	bare            bool
}

func analyze(query string, cat *schema.Catalog) (bindings, []reference, error) {
	var empty bindings
	tree, err := gosqlx.Parse(query)
	if err != nil {
		return empty, nil, err
	}
	defer ast.ReleaseAST(tree)
	deps := bindings{SelectDependencies: schema.TraceSelectDependencies(tree, cat)}
	if !deps.Complete || len(tree.UnicodeIdentifiers) != 0 {
		return empty, nil, errBinding
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || sqlshape.UncertainReference(s) {
		return empty, nil, errBinding
	}
	for _, ref := range s.From {
		if _, table := lookup(cat, ref.Name); table == nil {
			return empty, nil, errBinding
		}
	}
	for i := range s.Joins {
		if _, table := lookup(cat, s.Joins[i].Right.Name); table == nil {
			return empty, nil, errBinding
		}
	}
	// Clause inputs are deduplicated. Project every identifier separately
	// to bind repeated references and distinguish the two sides of a join.
	// A reference in ON ambiguous with a later source is refused here.
	probe := *s
	probe.Columns = nil
	var refs []reference
	collect := func(expr ast.Expression, projection bool) {
		ast.Inspect(expr, func(node ast.Node) bool {
			if id, ok := node.(*ast.Identifier); ok {
				probe.Columns = append(probe.Columns, id)
				refs = append(refs, reference{pos: id.Pos, qualifier: id.Table, name: id.Name, bare: projection && expr == id})
			}
			return true
		})
	}
	for _, expr := range s.Columns {
		collect(expr, true)
	}
	for i := range s.Joins {
		collect(s.Joins[i].Condition, false)
	}
	if s.Where != nil {
		collect(s.Where, false)
	}
	if len(refs) > 0 {
		bound := schema.TraceSelectLineage(&ast.AST{Statements: []ast.Statement{&probe}}, cat)
		if !bound.Complete || len(bound.Outputs) != len(refs) {
			return empty, nil, errBinding
		}
		for _, out := range bound.Outputs {
			if len(out.Inputs) != 1 {
				return empty, nil, errBinding
			}
			deps.columns = append(deps.columns, out.Inputs[0])
		}
	}
	return deps, refs, nil
}

func rewrite(query string, edits []reference, next string) (string, error) {
	t := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(t)
	tokens, err := t.TokenizeString(query)
	if err != nil {
		return query, err
	}
	for _, comment := range t.Comments {
		if strings.HasPrefix(comment.Text, "/*!") || strings.HasPrefix(comment.Text, "/*M!") {
			return query, errSpan
		}
	}
	// The catalog folds names. Check the original tokens because the AST
	// can drop redundant quotes and a backtick identifier loses its delimiters
	// in Token.Value even when Token.Quote is zero.
	for _, tok := range tokens {
		switch tok.Token.Type {
		case models.TokenTypeDoubleQuotedString:
			return query, errBinding
		case models.TokenTypeIdentifier:
			if tok.Token.Quote != 0 || tok.Start.Line != tok.End.Line || tok.End.Column-tok.Start.Column != len(tok.Token.Value) {
				return query, errBinding
			}
		}
	}
	if len(edits) == 0 {
		return query, nil
	}
	lines := []int{0}
	for i := range query {
		if query[i] == '\n' {
			lines = append(lines, i+1)
		}
	}
	b := make([]byte, 0, len(query))
	cursor, i := 0, 0
	for _, r := range edits {
		for i < len(tokens) && tokens[i].Start != r.pos {
			i++
		}
		if r.qualifier != "" {
			for _, part := range strings.Split(r.qualifier, ".") {
				if i+1 >= len(tokens) || tokens[i].Token.Value != part || tokens[i+1].Token.Type != models.TokenTypePeriod {
					return query, errSpan
				}
				i += 2
			}
		}
		if i >= len(tokens) {
			return query, errSpan
		}
		tok := tokens[i]
		i++
		if tok.Start.Line < 1 || tok.Start.Line > len(lines) || tok.End.Line != tok.Start.Line || tok.Token.Quote != 0 || !plain.MatchString(r.name) {
			return query, errSpan
		}
		base := lines[tok.Start.Line-1]
		start, end := base+tok.Start.Column-1, base+tok.End.Column-1
		if start < cursor || end <= start || end > len(query) || query[start:end] != r.name {
			return query, errSpan
		}
		b = append(b, query[cursor:start]...)
		b = append(b, next...)
		if r.bare {
			b = append(b, " AS "...)
			b = append(b, r.name...)
		}
		cursor = end
	}
	return string(append(b, query[cursor:]...)), nil
}
