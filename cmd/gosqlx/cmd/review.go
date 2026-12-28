// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/pkg/review"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newReviewCmd()) }

type reviewOptions struct {
	schema, owner, base, head, overlap, next, counts, dialect string
	table, from, to, grain                                    string
	fold, fail, strict, goTest                                bool
}

type reviewRun struct {
	*reviewOptions
	cmd       *cobra.Command
	validator *validate.SecurityValidator
	bytes     int
	files     int
}

func newReviewCmd() *cobra.Command {
	group := &cobra.Command{Use: "review", Short: "Review SQL changes against offline schema snapshots", Long: "Review local SQL and Go sources. Use plain CREATE TABLE snapshots. Reports use JSON by default except for the rollout summary. No database connection is needed."}
	for _, item := range []struct {
		use, short string
		run        func(*reviewRun, []string) error
	}{
		{"rollout OLD", "Check old and new query files or folders against schema snapshots", (*reviewRun).rollout},
		{"workload OBSERVATIONS", "Build a count manifest from observed statements in a SQL file or folder", (*reviewRun).workload},
		{"metric QUERY.sql", "Check a SUM for repeated contributions across a join", (*reviewRun).metric},
		{"scan SOURCE", "Check direct database/sql Scan destinations in a Go file or folder", (*reviewRun).scan},
		{"rename QUERIES", "Preview column edits in a SQL file or folder without writing sources", (*reviewRun).rename},
		{"witness BEFORE.sql AFTER.sql", "Reproduce a result difference with synthetic SQLite rows", (*reviewRun).witness},
	} {
		o := new(reviewOptions)
		c := &cobra.Command{Use: item.use, Short: item.short, Args: cobra.ExactArgs(len(strings.Fields(item.use)) - 1)}
		f := c.Flags()
		if c.Name() != "workload" {
			f.StringVar(&o.owner, "default-schema", "", "Default schema (required when a snapshot has several)")
			if c.Name() != "rollout" {
				f.StringVar(&o.schema, "schema", "", "CREATE TABLE snapshot (.sql, required)")
			}
		}
		if c.Name() == "rollout" || c.Name() == "workload" {
			f.StringVar(&o.dialect, "dialect", "postgresql", dialectFlagUsage("default postgresql"))
		}
		switch c.Name() {
		case "rollout":
			f.StringVar(&o.base, "base-schema", "", "Original CREATE TABLE snapshot (.sql, required)")
			f.StringVar(&o.head, "head-schema", "", "Proposed CREATE TABLE snapshot (.sql, required)")
			f.StringVar(&o.overlap, "overlap-schema", "", "Optional intermediate snapshot (.sql)")
			f.StringVar(&o.next, "new", "", "Candidate SQL file or folder (default same queries)")
			f.StringVar(&o.counts, "workload", "", "Local workload manifest (.json)")
			f.BoolVar(&o.fail, "fail-on-break", false, "Fail after reporting new or overlap breaks")
			f.BoolVar(&o.strict, "strict", false, "Require all snapshots to pass with stable bindings and source columns")
		case "workload":
			f.BoolVar(&o.fold, "fold", false, "Use folded v3 fingerprint groups")
		case "metric":
			f.StringVar(&o.grain, "grain", "", "Qualified left key, e.g. o.id or o.tenant,o.id (required)")
		case "rename":
			f.StringVar(&o.table, "table", "", "Physical table to edit (required)")
			f.StringVar(&o.from, "from", "", "Current column name (required)")
			f.StringVar(&o.to, "to", "", "Proposed column name (required)")
		case "witness":
			f.BoolVar(&o.goTest, "go-test", false, "Emit a Go test file instead of JSON (use -f auto)")
		}
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if o.goTest {
				if err := rejectGlobalFormat(cmd); err != nil {
					return err
				}
			} else if err := cmdutil.CheckOutputFormat(cmd.CommandPath(), format, "json"); err != nil {
				return err
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			v := validate.NewSecurityValidator()
			if n := cfg.Validation.Security.MaxFileSize; n > 0 && n < v.MaxFileSize {
				v.MaxFileSize = n
			}
			return item.run(&reviewRun{reviewOptions: o, cmd: cmd, validator: v}, args)
		}
		group.AddCommand(c)
	}
	return group
}

// Keep one budget across snapshots, scripts and both revisions.
func (r *reviewRun) read(path, ext string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("a %s input path is required", ext)
	}
	r.validator.AllowedExtensions = []string{ext}
	if err := r.validator.Validate(path); err != nil {
		return "", err
	}
	if outputFile != "" {
		if dst, err := os.Stat(outputFile); err == nil {
			src, err := os.Stat(path)
			if err != nil {
				return "", err
			}
			if os.SameFile(src, dst) {
				return "", errors.New("review output would overwrite an input")
			}
		}
	}
	r.files++
	if r.files > 1000 {
		return "", errors.New("review exceeds 1000 input files")
	}
	data, err := validate.ReadFileLimit(path, r.validator.MaxFileSize)
	if err != nil {
		return "", err
	}
	r.bytes += len(data)
	if r.bytes > 32<<20 {
		return "", errors.New("review input exceeds 32 MiB")
	}
	return string(data), nil
}

func (r *reviewRun) sources(path, ext string) (map[string]string, error) {
	files := map[string]string{}
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("review input contains a symbolic link")
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(p), ext) {
			return nil
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		if rel == "." {
			rel = filepath.Base(p)
		}
		data, err := r.read(p, ext)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no %s inputs", ext)
	}
	return files, nil
}

func (r *reviewRun) snapshot(path string) (*schema.Catalog, error) {
	ddl, err := r.read(path, ".sql")
	if err != nil {
		return nil, err
	}
	return review.LoadSnapshot(ddl, r.owner)
}

func (r *reviewRun) write(result any) error {
	if outputFile == "" {
		return encodeReview(r.cmd.OutOrStdout(), result)
	}
	return writeReviewFile(outputFile, result)
}

// Write in the destination directory, then replace the directory entry.
// This keeps partial output private, including when replacing a prior report,
// and never opens a destination symlink or hard-linked target for writing.
func writeReviewFile(path string, result any) (err error) {
	info, statErr := os.Lstat(path)
	if statErr == nil && !info.Mode().IsRegular() {
		return errors.New("review output must be a regular file")
	}
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gosqlx-review-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			if cleanupErr := os.Remove(name); cleanupErr != nil && !errors.Is(cleanupErr, fs.ErrNotExist) {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	writeErr := encodeReview(tmp, result)
	if err = errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func encodeReview(w io.Writer, result any) error {
	if data, ok := result.(string); ok {
		_, err := io.WriteString(w, data)
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
