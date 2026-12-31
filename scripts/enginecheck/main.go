// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Command enginecheck runs translated SQL on real databases and compares the
// rows with those of the original statement.
//
// Every statement in cases/<source>.sql runs on its own database, is translated
// with transpiler.Transpile to each target, and the translation runs there on
// the same data. Each result is one of:
//
//	same       the target returns the same rows
//	refused    the transpiler reports that it can't translate the statement
//	failed     the target database rejects the translation
//	different  the target returns other rows, without any error
//
// baseline.tsv holds the accepted results. The command fails when a result is
// worse than its baseline, in the order above. PostgreSQL, MySQL, MariaDB and
// ClickHouse run in Docker without a network; SQLite runs in this process.
//
// Usage:
//
//	go run ./scripts/enginecheck                    # check against baseline.tsv
//	go run ./scripts/enginecheck -update            # rewrite baseline.tsv
//	go run ./scripts/enginecheck -from mysql        # one source only
//	go run ./scripts/enginecheck -report out.md     # also write a Markdown report
//
// Exit codes: 0 no result is worse, 1 a result is worse, 2 the check could not run.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// targets are the databases that translations run on, in baseline column order.
var targets = []string{"postgresql", "mysql", "mariadb", "sqlite", "clickhouse"}

var errWorse = errors.New("a translation is worse than its baseline")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	switch {
	case err == nil || errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errWorse):
		fmt.Fprintln(os.Stderr, "enginecheck:", err)
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "enginecheck:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("enginecheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "scripts/enginecheck", "directory with baseline.tsv and cases/")
	from := fs.String("from", "", "check only this source dialect")
	update := fs.Bool("update", false, "rewrite baseline.tsv with the results of this run")
	report := fs.String("report", "", "also write a Markdown report to this file")
	timeout := fs.Duration("timeout", 20*time.Minute, "stop after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *update && *from != "" {
		return errors.New("-update rewrites the whole baseline, so it can't be used with -from")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	cases, err := loadCases(filepath.Join(*dir, "cases"))
	if err != nil {
		return err
	}
	basePath := filepath.Join(*dir, "baseline.tsv")
	var base baseline
	if !*update {
		if base, err = readBaseline(basePath); err != nil {
			return err
		}
		if err := base.covers(cases); err != nil {
			return err
		}
	}
	if *from != "" {
		cases = slices.DeleteFunc(cases, func(c testCase) bool { return c.source != *from })
		if len(cases) == 0 {
			return fmt.Errorf("no cases for source %q", *from)
		}
	}

	engines, stopEngines, err := startEngines(ctx, stderr)
	defer stopEngines()
	if err != nil {
		return err
	}
	results, err := check(ctx, engines, cases, transpiler.Transpile)
	if err != nil {
		return err
	}
	if *update {
		if err := writeBaseline(basePath, results); err != nil {
			return err
		}
		fmt.Fprint(stdout, summary(results))
		return nil
	}

	worse, better := base.compare(results)
	text := markdown(results, worse, better)
	fmt.Fprint(stdout, text)
	if *report != "" {
		if err := os.WriteFile(*report, []byte(text), 0o600); err != nil {
			return err
		}
	}
	if len(worse) > 0 {
		return errWorse
	}
	return nil
}

type transpileFunc func(sql string, from, to keywords.SQLDialect) (string, error)

// check runs every case on its source and on all targets. A case whose own
// statement fails is an error: it can't say anything about its translations.
func check(ctx context.Context, engines map[string]engine, cases []testCase, transpile transpileFunc) ([]result, error) {
	bySource := map[string][]int{}
	for i, c := range cases {
		bySource[c.oracle()] = append(bySource[c.oracle()], i)
	}
	want := make([]rows, len(cases))
	if err := eachEngine(engines, func(name string, e engine) error {
		var jobs []job
		for _, i := range bySource[name] {
			jobs = append(jobs, cases[i].original())
		}
		got, err := e.run(ctx, jobs)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		var broken []error
		for n, i := range bySource[name] {
			if got[n].err != "" {
				broken = append(broken, fmt.Errorf("%s case fails on %s itself: %s: %s", cases[i].source, name, cases[i].sql, got[n].err))
			}
			want[i] = got[n]
		}
		return errors.Join(broken...)
	}); err != nil {
		return nil, err
	}

	results := make([]result, len(cases))
	for i, c := range cases {
		results[i] = result{testCase: c, want: want[i], cells: make([]cell, len(targets))}
	}
	err := eachEngine(engines, func(name string, e engine) error {
		col := slices.Index(targets, name)
		var jobs []job
		var index []int
		for i, c := range cases {
			if c.source == name {
				continue
			}
			out, err := transpile(c.sql, keywords.SQLDialect(c.source), keywords.SQLDialect(name))
			if err != nil {
				results[i].cells[col] = cell{outcome: refused, got: rows{err: err.Error()}}
				continue
			}
			results[i].cells[col].translation = out
			jobs = append(jobs, job{sql: out, check: c.check})
			index = append(index, i)
		}
		got, err := e.run(ctx, jobs)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for n, i := range index {
			r := &results[i]
			r.cells[col].got = got[n]
			switch {
			case got[n].err != "":
				r.cells[col].outcome = failed
			case equalRows(r.want, got[n], r.ordered()):
				r.cells[col].outcome = same
			default:
				r.cells[col].outcome = different
			}
		}
		return nil
	})
	return results, err
}

// eachEngine calls fn for all engines at the same time and joins their errors.
func eachEngine(engines map[string]engine, fn func(name string, e engine) error) error {
	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	for i, name := range targets {
		wg.Go(func() { errs[i] = fn(name, engines[name]) })
	}
	wg.Wait()
	return errors.Join(errs...)
}
