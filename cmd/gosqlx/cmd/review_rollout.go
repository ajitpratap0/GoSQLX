// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/review"
	"github.com/ajitpratap0/GoSQLX/pkg/review/workload"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func (r *reviewRun) workload(args []string) error {
	m, err := workload.New(r.dialect, r.fold)
	if err != nil {
		return err
	}
	files, err := r.sources(args[0], ".sql")
	if err != nil {
		return err
	}
	for _, text := range files {
		for _, part := range gosqlx.SplitScript(text, m.Dialect) {
			if part.Directive {
				return errors.New("workload cannot contain client directives")
			}
			if emptyinput.HoldsNoStatements(part.Text, keywords.SQLDialect(m.Dialect)) {
				continue
			}
			if err := m.Add(part.Text, 1); err != nil {
				return err
			}
		}
	}
	if len(m.Counts) == 0 {
		return errors.New("no statements to count")
	}
	return r.write(m)
}

func (r *reviewRun) manifest() (*workload.Manifest, error) {
	body, err := r.read(r.counts, ".json")
	if err != nil {
		return nil, err
	}
	var m workload.Manifest
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid workload JSON")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *reviewRun) rollout(args []string) error {
	var err error
	in := review.Input{Dialect: r.dialect}
	if in.Base, err = r.snapshot(r.base); err != nil {
		return fmt.Errorf("base schema: %w", err)
	}
	if in.Head, err = r.snapshot(r.head); err != nil {
		return fmt.Errorf("head schema: %w", err)
	}
	if r.overlap != "" {
		if in.Overlap, err = r.snapshot(r.overlap); err != nil {
			return fmt.Errorf("overlap schema: %w", err)
		}
	}
	if in.Old, err = r.sources(args[0], ".sql"); err != nil {
		return err
	}
	if r.next != "" {
		if in.New, err = r.sources(r.next, ".sql"); err != nil {
			return err
		}
	}
	if r.counts != "" {
		if in.Workload, err = r.manifest(); err != nil {
			return err
		}
	}
	report, err := review.Compare(in)
	if err != nil {
		return err
	}
	var data any = report
	if !formatSet() {
		data = rolloutText(report)
	}
	if err := r.write(data); err != nil {
		return err
	}
	if (r.fail || r.strict) && report.Breaks != 0 {
		return errors.New("rollout found a new or overlap break")
	}
	if r.strict {
		if report.Incomplete != 0 {
			return errors.New("rollout checks are incomplete")
		}
		for _, q := range report.Queries {
			if q.Change != "unchanged" {
				return errors.New("a requested schema check failed or source metadata changed")
			}
		}
	}
	return nil
}

func rolloutText(report review.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SQL rollout · %s · %d query versions · %d new or overlap breaks · %d incomplete\n", report.Dialect, len(report.Queries), report.Breaks, report.Incomplete)
	for _, q := range report.Queries {
		fmt.Fprintf(&b, "%q #%d  %s %s  %s", q.File, q.Statement, q.Revision, q.Kind, q.Change)
		if len(q.Edits) > 0 {
			fmt.Fprintf(&b, "  edits=%s", strings.Join(q.Edits, ","))
		}
		check := func(label string, c review.Check) {
			fmt.Fprintf(&b, "  %s=%s", label, c.State)
			if c.Detail != "" {
				fmt.Fprintf(&b, " (%q)", c.Detail)
			}
		}
		check("base", q.Base)
		if q.Overlap != nil {
			check("overlap", *q.Overlap)
		}
		check("head", q.Head)
		if q.Usage != nil {
			fmt.Fprintf(&b, "  usage=%s", q.Usage.State)
			if q.Usage.State == "matched" {
				fmt.Fprintf(&b, " (%d)", q.Usage.Count)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}
