// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Each query sees the same tiny fixture on a private, single connection.
func withRows(setup []string, query string, inspect func(*sql.Rows) error) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	for _, stmt := range setup {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	return inspect(rows)
}

func run(setup []string, query string) ([][]any, error) {
	result := [][]any{}
	err := withRows(setup, query, func(rows *sql.Rows) error {
		cols, err := rows.Columns()
		if err != nil {
			return err
		}
		for rows.Next() {
			row := make([]any, len(cols))
			dest := make([]any, len(cols))
			for i := range row {
				dest[i] = &row[i]
			}
			if err := rows.Scan(dest...); err != nil {
				return err
			}
			result = append(result, row)
		}
		return rows.Err()
	})
	return result, err
}

// Go syntax distinguishes nil, quoted strings and integers in this subset.
func bag(rows [][]any) map[string]int {
	counts := make(map[string]int)
	for _, row := range rows {
		counts[fmt.Sprintf("%#v", row)]++
	}
	return counts
}
