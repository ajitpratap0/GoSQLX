// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package bindcore holds what the C binding (behind Python) and the npm
// package share: optimizer advice, the schema check and column lineage, with
// the JSON field names both use.
//
// Every function returns a DialectError for an unknown dialect, a DDLError
// for a schema that does not parse, and the parser's error for the SQL.
package bindcore

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/advisor"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// DialectError reports a dialect name that is not supported.
type DialectError struct{ Err error }

func (e *DialectError) Error() string { return e.Err.Error() }
func (e *DialectError) Unwrap() error { return e.Err }

// DDLError reports CREATE TABLE text that could not be read.
type DDLError struct{ Err error }

func (e *DDLError) Error() string { return "schema: " + e.Err.Error() }
func (e *DDLError) Unwrap() error { return e.Err }

// Advice is the result of Optimize.
type Advice struct {
	Score       int          `json:"score"`      // 100 is best
	Complexity  string       `json:"complexity"` // simple, moderate or complex
	Suggestions []Suggestion `json:"suggestions"`
}

// Suggestion is one piece of optimizer advice.
type Suggestion struct {
	RuleID       string `json:"rule_id"`
	Severity     string `json:"severity"`
	Message      string `json:"message"`
	Detail       string `json:"detail"`
	Line         int    `json:"line"` // from 1; 0 when unknown
	Column       int    `json:"column"`
	SuggestedSQL string `json:"suggested_sql"`
}

// SchemaReport is the result of CheckSchema.
type SchemaReport struct {
	Valid  bool    `json:"valid"` // no issue is an error; warnings are allowed
	Issues []Issue `json:"issues"`
}

// Issue is a problem found while binding names to the schema. Severity is
// "error" or "warning"; a check that could not be completed is a warning.
type Issue struct {
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
	Line       int    `json:"line"` // from 1; 0 when unknown
	Column     int    `json:"column"`
}

// LineageReport is the result of Lineage. Outputs is empty for a query that
// cannot be traced, so check Complete first.
type LineageReport struct {
	Complete bool            `json:"complete"`
	Outputs  []LineageOutput `json:"outputs"`
	Issues   []Issue         `json:"issues"`
}

// LineageOutput is one result column. Inputs is meaningful only when Resolved
// is true; then no inputs means a constant or COUNT(*).
type LineageOutput struct {
	Ordinal  int      `json:"ordinal"` // from 1
	Name     string   `json:"name"`    // empty for an unnamed expression
	Resolved bool     `json:"resolved"`
	Inputs   []Column `json:"inputs"`
}

// Column is a column of a table in the schema.
type Column struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	Column string `json:"column"`
}

// Optimize returns the advice of all optimizer rules for sql.
func Optimize(sql, dialect string) (*Advice, error) {
	tree, err := parse(sql, dialect)
	if err != nil {
		return nil, err
	}
	res := advisor.New().Analyze(tree)
	out := &Advice{Score: res.Score, Complexity: res.QueryComplexity, Suggestions: make([]Suggestion, 0, len(res.Suggestions))}
	for _, s := range res.Suggestions {
		out.Suggestions = append(out.Suggestions, Suggestion{
			RuleID: s.RuleID, Severity: s.Severity, Message: s.Message, Detail: s.Detail,
			Line: s.Line, Column: s.Column, SuggestedSQL: s.SuggestedSQL,
		})
	}
	return out, nil
}

// CheckSchema checks the tables and columns that sql uses against the CREATE
// TABLE and ALTER TABLE statements in ddl, each block of a query in its own
// scope. Both texts are read in dialect.
func CheckSchema(sql, ddl, dialect string) (*SchemaReport, error) {
	tree, cat, err := load(sql, ddl, dialect)
	if err != nil {
		return nil, err
	}
	out := &SchemaReport{Valid: true, Issues: issues(schema.ValidateQueryScoped(tree, cat))}
	for _, issue := range out.Issues {
		if issue.Severity != "warning" {
			out.Valid = false
		}
	}
	return out, nil
}

// Lineage reports the table columns behind each result column of the single
// query in sql, given the CREATE TABLE statements in ddl. It follows WITH
// queries, subqueries, UNION and wildcards. Columns that only choose rows, as
// in WHERE and ON, are neither listed nor checked.
func Lineage(sql, ddl, dialect string) (*LineageReport, error) {
	tree, cat, err := load(sql, ddl, dialect)
	if err != nil {
		return nil, err
	}
	report := schema.TraceColumnLineage(tree, cat)
	out := &LineageReport{Complete: report.Complete, Outputs: make([]LineageOutput, 0, len(report.Outputs)), Issues: issues(report.Diagnostics)}
	for _, o := range report.Outputs {
		inputs := make([]Column, 0, len(o.Inputs))
		for _, in := range o.Inputs {
			inputs = append(inputs, Column{Schema: in.Schema, Table: in.Table, Column: in.Name})
		}
		out.Outputs = append(out.Outputs, LineageOutput{Ordinal: o.Ordinal, Name: o.Name, Resolved: o.Resolved, Inputs: inputs})
	}
	return out, nil
}

func issues(errs []schema.ValidationError) []Issue {
	out := make([]Issue, 0, len(errs))
	for _, e := range errs {
		out = append(out, Issue{Severity: e.Severity, Message: e.Message, Suggestion: e.Suggestion, Line: e.Line, Column: e.Column})
	}
	return out
}

func load(sql, ddl, dialect string) (*ast.AST, *schema.Catalog, error) {
	tree, err := parse(sql, dialect)
	if err != nil {
		return nil, nil, err
	}
	tables, err := parse(ddl, dialect)
	if err != nil {
		return nil, nil, &DDLError{Err: err}
	}
	cat, err := schema.LoadCatalogFromAST(tables)
	if err != nil {
		return nil, nil, &DDLError{Err: err}
	}
	if len(cat.Schemas) == 0 || tableCount(cat) == 0 {
		return nil, nil, &DDLError{Err: fmt.Errorf("no CREATE TABLE statement found")}
	}
	return tree, cat, nil
}

func tableCount(cat *schema.Catalog) int {
	n := 0
	for _, s := range cat.Schemas {
		n += len(s.Tables)
	}
	return n
}

func parse(sql, dialect string) (*ast.AST, error) {
	d, err := keywords.ResolveDialect(dialect)
	if err != nil {
		return nil, &DialectError{Err: err}
	}
	var tree *ast.AST
	if d == "" {
		tree, err = gosqlx.Parse(sql)
	} else {
		tree, err = gosqlx.ParseWithDialect(sql, d)
	}
	if err != nil && emptyinput.HoldsNoStatements(sql, d) {
		return ast.NewAST(), nil // valid with no statements, as everywhere else
	}
	return tree, err
}
