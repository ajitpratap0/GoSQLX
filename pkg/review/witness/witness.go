// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package witness constructs small SQLite counterexamples for offline SQL review.
// Fixtures use synthetic INTEGER and TEXT columns without production constraints,
// collations or data. A difference describes only the generated fixture.
package witness

import (
	_ "embed"
	"errors"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Case includes reconstructed queries, observed rows and a standalone _test.go file.
type Case struct {
	Setup      []string `json:"setup"`
	Before     string   `json:"before"`
	After      string   `json:"after"`
	BeforeRows [][]any  `json:"before_rows"`
	AfterRows  [][]any  `json:"after_rows"`
	TestGo     string   `json:"test_go"`
}

var errUnsupported = errors.New("witness: unsupported SQL change or unresolved name")

// Match the entire source before parsing. This excludes comments, extra statements,
// quoted identifiers and syntax the parser might normalize or discard.
const (
	id    = `[a-z_][a-z0-9_]{0,62}`
	ref   = id + `\.` + id
	start = `(?i)^\s*select\s+`
	end   = `\s*;?\s*$`
	table = id + `\s+(?:as\s+)?` + id
)

var (
	identifier = regexp.MustCompile("(?i)^" + id + "$")
	ascii      = regexp.MustCompile(`^[\t\n\r -~]+$`)
	filter     = regexp.MustCompile(start + id + `\s+from\s+` + id + `\s+where\s+` + id +
		`\s*(<>|!=|<=|>=|=|<|>)\s*('[a-z0-9_ ]{0,64}'|0|[1-9][0-9]{0,8})` + end)
	join = regexp.MustCompile(start + ref + `\s*,\s*` + ref + `\s+from\s+` + table +
		`\s+(inner|left(?:\s+outer)?)\s+join\s+` + table + `\s+on\s+` + ref + `\s*=\s*` + ref + end)
)

type relation struct{ name, alias, project, key string }
type query struct {
	left, right relation
	op, literal string
}

func (r relation) valid(cat *schema.Catalog) bool {
	names := []string{r.name, r.project, r.key}
	if r.alias != "" {
		names = append(names, r.alias)
	}
	for _, name := range names {
		lower := strings.ToLower(name)
		if !identifier.MatchString(name) || strings.HasPrefix(lower, "sqlite_") {
			return false
		}
		switch lower {
		case "current_date", "current_time", "current_timestamp", "null", "true", "false", "natural", "rowid", "_rowid_", "oid":
			return false
		}
	}
	if cat == nil {
		return true
	}
	owner, ok := cat.GetDefaultSchema()
	if !ok || owner == nil {
		return false
	}
	t, ok := owner.GetTable(r.name)
	if !ok || t == nil {
		return false
	}
	for _, name := range []string{r.project, r.key} {
		if c, ok := t.GetColumn(name); !ok || c == nil {
			return false
		}
	}
	return true
}

func parse(src string, cat *schema.Catalog) (query, error) {
	if len(src) > 1024 || !ascii.MatchString(src) {
		return query{}, errUnsupported
	}
	f := filter.FindStringSubmatch(src)
	if f == nil && !join.MatchString(src) {
		return query{}, errUnsupported
	}
	tree, err := gosqlx.Parse(src)
	if err != nil {
		return query{}, errUnsupported
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		return query{}, errUnsupported
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(s.From) != 1 || len(s.Columns) == 0 {
		return query{}, errUnsupported
	}
	first, ok := s.Columns[0].(*ast.Identifier)
	if !ok {
		return query{}, errUnsupported
	}
	base := s.From[0]
	if f != nil {
		pred, ok := s.Where.(*ast.BinaryExpression)
		if !ok {
			return query{}, errUnsupported
		}
		key, ok := pred.Left.(*ast.Identifier)
		if !ok {
			return query{}, errUnsupported
		}
		if _, ok := pred.Right.(*ast.LiteralValue); !ok {
			return query{}, errUnsupported
		}
		a := relation{base.Name, "", first.Name, key.Name}
		if !a.valid(cat) {
			return query{}, errUnsupported
		}
		return query{left: a, op: f[1], literal: f[2]}, nil
	}
	if len(s.Joins) != 1 || len(s.Columns) != 2 {
		return query{}, errUnsupported
	}
	j := s.Joins[0]
	cond, ok := j.Condition.(*ast.BinaryExpression)
	if !ok || cond.Operator != "=" {
		return query{}, errUnsupported
	}
	second, ok := s.Columns[1].(*ast.Identifier)
	x, xok := cond.Left.(*ast.Identifier)
	y, yok := cond.Right.(*ast.Identifier)
	if !ok || !xok || !yok {
		return query{}, errUnsupported
	}
	if x.Table == j.Right.Alias {
		x, y = y, x
	}
	a := relation{base.Name, base.Alias, first.Name, x.Name}
	b := relation{j.Right.Name, j.Right.Alias, second.Name, y.Name}
	if a.alias == "" || b.alias == "" || first.Table != a.alias || second.Table != b.alias || x.Table != a.alias || y.Table != b.alias {
		return query{}, errUnsupported
	}
	if strings.EqualFold(a.alias, b.alias) || strings.EqualFold(a.name, b.name) || strings.EqualFold(b.project, b.key) || !a.valid(cat) || !b.valid(cat) {
		return query{}, errUnsupported
	}
	return query{left: a, right: b, op: j.Type}, nil
}

func (q query) sql() string {
	a, b := q.left, q.right
	if q.literal != "" {
		return fmt.Sprintf("SELECT %s FROM %s WHERE %s %s %s", a.project, a.name, a.key, q.op, q.literal)
	}
	return fmt.Sprintf("SELECT %s.%s, %s.%s FROM %s AS %s %s JOIN %s AS %s ON %s.%s = %s.%s",
		a.alias, a.project, b.alias, b.project, a.name, a.alias, q.op, b.name, b.alias, b.alias, b.key, a.alias, a.key)
}

func (r relation) create(kind string) string {
	cols := r.key + " " + kind
	if !strings.EqualFold(r.key, r.project) {
		cols = r.project + " INTEGER, " + cols
	}
	return "CREATE TABLE " + r.name + " (" + cols + ")"
}

func fixtures(p, q query) ([][]string, error) {
	a, b := p.left, p.right
	if p == q || a != q.left || b != q.right {
		return nil, errUnsupported
	}
	if p.literal == "" {
		if p.op != "INNER" || q.op != "LEFT" {
			return nil, errUnsupported
		}
		values := "(1, 1), (2, 2)"
		if strings.EqualFold(a.project, a.key) {
			values = "(1), (2)"
		}
		return [][]string{{
			a.create("INTEGER"),
			fmt.Sprintf("CREATE TABLE %s (%s INTEGER, %s TEXT)", b.name, b.key, b.project),
			"INSERT INTO " + a.name + " VALUES " + values,
			"INSERT INTO " + b.name + " VALUES (1, 'ok')",
		}}, nil
	}
	kind := "INTEGER"
	values := []string{p.literal, q.literal}
	if (p.literal[0] == '\'') != (q.literal[0] == '\'') {
		return nil, errUnsupported
	}
	if p.literal[0] == '\'' {
		kind = "TEXT"
		// Probe just above each boundary as well as the extremes. For
		// example, > 'a' and >= 'b' agree at both endpoints.
		for _, v := range values {
			values = append(values, strings.TrimSuffix(v, "'")+"!'")
		}
		values = append(values, "''", "'~'")
	} else {
		for _, v := range values {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, errUnsupported
			}
			values = append(values, strconv.Itoa(n-1), strconv.Itoa(n+1))
		}
	}
	var out [][]string
	// Two equality filters can return the same number of rows while
	// selecting different records. Prefer evidence that preserves the count.
	if p.op == "=" && q.op == "=" && !strings.EqualFold(a.project, a.key) {
		stmt := "INSERT INTO " + a.name + " VALUES (1, " + p.literal + "), (2, " + q.literal + ")"
		return [][]string{{a.create(kind), stmt}}, nil
	}
	for _, v := range values {
		if !strings.EqualFold(a.project, a.key) {
			v = "1, " + v
		}
		out = append(out, []string{a.create(kind), "INSERT INTO " + a.name + " VALUES (" + v + ")"})
	}
	return out, nil
}

// Generate accepts one projected column and a comparison against a short simple
// string or unsigned integer, or an INNER to LEFT equijoin with two aliases and
// one projected column per side. A non-nil catalog checks names only.
func Generate(before, after string, cat *schema.Catalog) (Case, error) {
	p, err := parse(before, cat)
	if err != nil {
		return Case{}, err
	}
	q, err := parse(after, cat)
	if err != nil {
		return Case{}, err
	}
	setups, err := fixtures(p, q)
	if err != nil {
		return Case{}, err
	}
	for _, setup := range setups {
		c := Case{Setup: setup, Before: p.sql(), After: q.sql()}
		c.BeforeRows, err = run(setup, c.Before)
		if err != nil {
			return Case{}, err
		}
		c.AfterRows, err = run(setup, c.After)
		if err != nil {
			return Case{}, err
		}
		if !maps.Equal(bag(c.BeforeRows), bag(c.AfterRows)) {
			c.TestGo, err = c.testSource(runner, p.literal == "")
			if err != nil {
				return Case{}, err
			}
			return c, nil
		}
	}
	return Case{}, errors.New("witness: no difference found on synthetic rows")
}

//go:embed runner.go
var runner string

func (c Case) testSource(source string, joinCase bool) (string, error) {
	// Locate the actual package clause, even if comments mention it first.
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "runner.go", source, parser.PackageClauseOnly)
	if err != nil {
		return "", fmt.Errorf("witness: parse runner package: %w", err)
	}
	if file.Name.Name != "witness" {
		return "", errors.New("witness: missing runner package")
	}
	header := source[:files.PositionFor(file.Package, false).Offset]
	body := source[files.PositionFor(file.Name.End(), false).Offset:]
	src := header + `package witness_test

import (
 "maps"
 "testing"
)
` + body + fmt.Sprintf(`
func TestRegression(t *testing.T) {
 setup := %#v
 check := func(query string, want map[string]int) {
  t.Helper()
  rows, err := run(setup, query)
  if err != nil {
   t.Fatal(err)
  }
  if got := bag(rows); !maps.Equal(got, want) {
   t.Fatalf("%%s: got %%v, want %%v", query, got, want)
  }
 }
 check(%q,%#v)
 check(%q,%#v)
}
`, c.Setup, c.Before, bag(c.BeforeRows), c.After, bag(c.AfterRows))
	if joinCase {
		src += fmt.Sprintf(`
// TestScanNull reproduces the effect on a string destination even when
// the matched row's value is non-null. Keep the nullable control.
func TestScanNull(t *testing.T) {
 setup := %#v
 check := func(query string, expectMissing bool) {
  t.Helper()
  missing:=false
  err:=withRows(setup,query,func(rows *sql.Rows)error{
   for rows.Next(){
    var id int
    var code sql.NullString
    if err:=rows.Scan(&id,&code);err!=nil{return err}
    var scalar string
    err:=rows.Scan(&id,&scalar)
    if code.Valid {
     if err!=nil{return err}
     if scalar!=code.String{return errors.New("unexpected scan value")}
    } else {
     if id!=2 || err==nil {return errors.New("expected synthetic row 2 to fail conversion to string")}
     missing=true
    }
   }
   return rows.Err()
  })
  if err!=nil{t.Fatal(err)}
  if missing!=expectMissing{t.Fatal("unexpected NULL exposure")}
 }
 check(%q,false)
 check(%q,true)
}
`, c.Setup, c.Before, c.After)
	}
	formatted, err := format.Source([]byte(src))
	return string(formatted), err
}
