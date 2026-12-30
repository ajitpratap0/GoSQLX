// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/review/metric"
	"github.com/ajitpratap0/GoSQLX/pkg/review/rename"
	"github.com/ajitpratap0/GoSQLX/pkg/review/scan"
	"github.com/ajitpratap0/GoSQLX/pkg/review/witness"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

func (r *reviewRun) metric(args []string) error {
	cat, err := r.snapshot(r.schema)
	if err != nil {
		return err
	}
	query, err := r.read(args[0], ".sql")
	if err != nil {
		return err
	}
	result, err := metric.Check(query, r.grain, cat)
	if err != nil {
		return err
	}
	return r.write(result)
}

func (r *reviewRun) witness(args []string) error {
	cat, err := r.snapshot(r.schema)
	if err != nil {
		return err
	}
	before, err := r.read(args[0], ".sql")
	if err != nil {
		return err
	}
	after, err := r.read(args[1], ".sql")
	if err != nil {
		return err
	}
	example, err := witness.Generate(before, after, cat)
	if err != nil {
		return err
	}
	if r.goTest {
		return r.write(example.TestGo)
	}
	return r.write(example)
}

type reviewScan struct {
	File     string         `json:"file"`
	Findings []scan.Finding `json:"findings"`
}

func (r *reviewRun) scan(args []string) error {
	cat, err := r.snapshot(r.schema)
	if err != nil {
		return err
	}
	files, err := r.sources(args[0], ".go")
	if err != nil {
		return err
	}
	out := make([]reviewScan, 0, len(files))
	for _, name := range slices.Sorted(maps.Keys(files)) {
		findings, err := scan.Check(name, []byte(files[name]), cat)
		if err != nil {
			return fmt.Errorf("scan %q: %w", name, err)
		}
		if findings == nil {
			findings = []scan.Finding{}
		}
		out = append(out, reviewScan{name, findings})
	}
	return r.write(out)
}

type reviewPreview struct {
	File   string `json:"file"`
	State  string `json:"state"`
	SQL    string `json:"preview,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (r *reviewRun) rename(args []string) error {
	if r.table == "" || r.from == "" || r.to == "" {
		return errors.New("specify --table, --from and --to")
	}
	cat, err := r.snapshot(r.schema)
	if err != nil {
		return err
	}
	files, err := r.sources(args[0], ".sql")
	if err != nil {
		return err
	}
	out := make([]reviewPreview, 0, len(files))
	for _, name := range slices.Sorted(maps.Keys(files)) {
		row := reviewPreview{File: name, State: "unchanged"}
		next, err := r.preview(files[name], cat)
		if err != nil {
			row.State = "incomplete"
			row.Detail = err.Error()
		} else if next != files[name] {
			row.State = "changed"
			row.SQL = next
		}
		out = append(out, row)
	}
	return r.write(out)
}

// A file's preview is all-or-nothing. Keep the exact text between the
// splitter's original spans, including separators and trailing whitespace.
func (r *reviewRun) preview(src string, cat *schema.Catalog) (string, error) {
	var out strings.Builder
	for i, part := range gosqlx.SplitScript(src, "postgresql") {
		if part.Directive {
			return "", errors.New("cannot preview client directives")
		}
		prefix, suffix, found := strings.Cut(src, part.Text)
		if !found {
			return "", errors.New("missing statement span")
		}
		out.WriteString(prefix)
		sql := part.Text
		if !emptyinput.HoldsNoStatements(sql, "postgresql") {
			var err error
			sql, err = rename.Preview(sql, cat, r.table, r.from, r.to)
			if err != nil {
				return "", fmt.Errorf("statement %d: %w", i+1, err)
			}
		}
		out.WriteString(sql)
		src = suffix
	}
	out.WriteString(src)
	return out.String(), nil
}
