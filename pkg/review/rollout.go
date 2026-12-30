// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/review/workload"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Input maps stable file names to scripts. Omit New to review the same files
// against a schema-only change. Use LoadSnapshot for the borrowed catalogs.
type Input struct {
	Base, Head, Overlap *schema.Catalog
	Old, New            map[string]string
	Dialect             string
	Workload            *workload.Manifest
}

// Report is ordered by file and statement, or observed frequency when known.
type Report struct {
	Version    int     `json:"version"`
	Dialect    string  `json:"dialect"`
	Breaks     int     `json:"breaks"`
	Incomplete int     `json:"incomplete"`
	Queries    []Query `json:"queries"`
}

// Query tracks one reader or writer across all supplied snapshots.
type Query struct {
	File      string          `json:"file"`
	Statement int             `json:"statement"`
	Revision  string          `json:"revision"`
	Kind      string          `json:"kind"`
	Change    string          `json:"change"`
	Edits     []string        `json:"edits,omitempty"`
	Base      Check           `json:"base"`
	Head      Check           `json:"head"`
	Overlap   *Check          `json:"overlap,omitempty"`
	Usage     *workload.Usage `json:"usage,omitempty"`
}

// Check distinguishes established failures from unsupported input.
type Check struct {
	State   string     `json:"state"`
	Detail  string     `json:"detail,omitempty"`
	Line    int        `json:"line,omitempty"`
	Tables  []string   `json:"tables,omitempty"`
	Outputs [][]string `json:"outputs,omitempty"`
	Columns []Column   `json:"source_columns,omitempty"`
	JoinOn  [][]string `json:"join_on,omitempty"`
	Where   []string   `json:"where,omitempty"`
}

// Column is declared metadata of a direct output's source, before outer
// joins and filters. It does not describe the nullability of the final row.
type Column struct {
	Ordinal  int    `json:"ordinal"`
	Label    string `json:"label"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
}

func statements(src string, d keywords.SQLDialect) []gosqlx.ScriptPart {
	parts := gosqlx.SplitScript(src, string(d))
	return slices.DeleteFunc(parts, func(p gosqlx.ScriptPart) bool {
		return !p.Directive && emptyinput.HoldsNoStatements(p.Text, d)
	})
}

// Compare checks every version independently, including unchanged files.
// It does not run SQL, assume migrations are synchronized or compare by digest.
func Compare(in Input) (Report, error) {
	if in.Dialect == "" {
		in.Dialect = "postgresql"
	}
	d, err := keywords.ResolveDialect(in.Dialect)
	if err != nil || d == "" {
		return Report{}, errors.New("invalid review dialect")
	}
	for _, cat := range []*schema.Catalog{in.Base, in.Head, in.Overlap} {
		if cat == nil {
			continue
		}
		if owner, ok := cat.GetSchema(cat.DefaultSchema); !ok || owner == nil {
			return Report{}, errors.New("snapshot needs a default schema")
		}
	}
	if in.Base == nil || in.Head == nil {
		return Report{}, errors.New("base and head schemas required")
	}
	if in.New == nil {
		in.New = in.Old
	}
	r := Report{Version: 1, Dialect: string(d)}
	candidates := map[string]string{}
	names := make([]string, 0, len(in.Old)+len(in.New))
	for name := range in.Old {
		names = append(names, name)
	}
	for name := range in.New {
		if _, ok := in.Old[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "" {
			return Report{}, errors.New("empty query file ID")
		}
		old := statements(in.Old[name], d)
		next := old
		if in.Old[name] != in.New[name] {
			next = statements(in.New[name], d)
		}
		var changedContext [2]bool
		for i := 0; i < max(len(old), len(next)); i++ {
			shared := i < len(old) && i < len(next) && old[i].Directive == next[i].Directive && strings.TrimSpace(old[i].Text) == strings.TrimSpace(next[i].Text) && changedContext[0] == changedContext[1]
			for side, parts := range [][]gosqlx.ScriptPart{old, next} {
				if i >= len(parts) {
					continue
				}
				part := parts[i]
				q := Query{File: name, Statement: i + 1, Revision: "old"}
				if shared {
					if side == 1 {
						continue
					}
					q.Revision = "both"
				} else if side == 1 {
					q.Revision = "new"
					if len(old) == len(next) {
						q.Edits = compareSyntax(old[i], part, d)
					} else {
						q.Edits = []string{"unpaired"}
					}
				}
				if len(r.Queries) >= 10000 {
					return Report{}, errors.New("review exceeds 10000 query versions")
				}
				if changedContext[side] {
					c := incomplete("earlier statement may have changed the schema or session")
					q.Kind, q.Change, q.Base, q.Head = "unknown", "incomplete", c, c
					if in.Overlap != nil {
						q.Overlap = &c
					}
				} else {
					q.inspect(part, d, in)
					if q.Kind == "context" {
						changedContext[side] = true
						if shared {
							changedContext[1] = true
						}
					}
				}
				if q.Change == "new_break" || q.Change == "overlap_break" {
					r.Breaks++
				}
				if q.Base.State == "incomplete" || q.Head.State == "incomplete" || (q.Overlap != nil && q.Overlap.State == "incomplete") {
					r.Incomplete++
				}
				if in.Workload != nil {
					candidates[q.id()] = part.Text
				}
				r.Queries = append(r.Queries, q)
			}
		}
	}
	if len(r.Queries) == 0 {
		return Report{}, errors.New("no SQL statements to review")
	}
	if in.Workload != nil {
		if in.Workload.Dialect != string(d) {
			return Report{}, errors.New("workload dialect differs from review dialect")
		}
		ranked, e := in.Workload.Rank(candidates)
		if e != nil {
			return Report{}, e
		}
		usage := make(map[string]*workload.Usage, len(ranked))
		for i := range ranked {
			usage[ranked[i].ID] = &ranked[i]
		}
		for i := range r.Queries {
			r.Queries[i].Usage = usage[r.Queries[i].id()]
		}
		sort.SliceStable(r.Queries, func(i, j int) bool { return r.Queries[i].Usage.Count > r.Queries[j].Usage.Count })
	}
	return r, nil
}

func (q Query) id() string { return fmt.Sprintf("%s#%d@%s", q.File, q.Statement, q.Revision) }

func (q *Query) inspect(part gosqlx.ScriptPart, d keywords.SQLDialect, in Input) {
	q.Kind = "unknown"
	var tree *ast.AST
	var err error
	if !part.Directive {
		tree, err = gosqlx.ParseWithDialect(part.Text, d)
		if err == nil {
			defer ast.ReleaseAST(tree)
		}
	}
	check := func(cat *schema.Catalog) Check {
		if part.Directive {
			q.Kind = "context"
			return incomplete("client directive")
		}
		if err != nil || tree == nil || len(tree.Statements) != 1 {
			q.Kind = "context"
			return incomplete("cannot parse a single statement")
		}
		if _, lost := tree.LostNameDelimiter(); lost {
			return incomplete("ambiguous quoting")
		}
		switch s := tree.Statements[0].(type) {
		case *ast.SelectStatement:
			q.Kind = "read"
			return readCheck(tree, s, cat)
		case *ast.InsertStatement:
			q.Kind = "insert"
			return insertCheck(s, cat)
		case *ast.DeleteStatement, *ast.UpdateStatement:
			return incomplete("unsupported write")
		default:
			q.Kind = "context"
			return incomplete("unsupported statement")
		}
	}
	q.Base = check(in.Base)
	q.Head = check(in.Head)
	if in.Overlap != nil {
		v := check(in.Overlap)
		q.Overlap = &v
	}
	switch {
	case q.Head.State == "broken" && (q.Base.State == "ok" || q.Revision == "new"):
		q.Change = "new_break"
	case q.Overlap != nil && q.Overlap.State == "broken" && (q.Base.State == "ok" || q.Head.State == "ok"):
		q.Change = "overlap_break"
	case q.Base.State == "incomplete" || q.Head.State == "incomplete" || (q.Overlap != nil && q.Overlap.State == "incomplete"):
		q.Change = "incomplete"
	case q.Head.State == "broken":
		q.Change = "pre_existing"
	case q.Base.State == "broken" && q.Revision == "new":
		q.Change = "requires_schema"
	case q.Base.State == "broken":
		q.Change = "resolved"
	case !sameBindings(q.Base, q.Head) || (q.Overlap != nil && !sameBindings(q.Base, *q.Overlap)):
		q.Change = "changed_binding"
	case !slices.Equal(q.Base.Columns, q.Head.Columns) || (q.Overlap != nil && !slices.Equal(q.Base.Columns, q.Overlap.Columns)):
		q.Change = "changed_column"
	default:
		q.Change = "unchanged"
	}
}

func sameBindings(a, b Check) bool {
	equal := func(x, y []string) bool { return slices.EqualFunc(x, y, strings.EqualFold) }
	return equal(a.Tables, b.Tables) && equal(a.Where, b.Where) && slices.EqualFunc(a.Outputs, b.Outputs, equal) && slices.EqualFunc(a.JoinOn, b.JoinOn, equal)
}
