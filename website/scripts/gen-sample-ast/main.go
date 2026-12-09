// Command gen-sample-ast writes the real GoSQLX AST JSON v1 and formatted SQL
// for the homepage demo's sample query (the same astjson and formatter output
// wasm/main.go returns), so the demo renders real output before WASM loads.
//
// Usage: go run ./website/scripts/gen-sample-ast <sql-file> <out-json>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/astjson"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: gen-sample-ast <sql-file> <out-json>")
	}
	raw, err := os.ReadFile(os.Args[1]) // #nosec G703 -- input path is a CLI argument of this website build script
	if err != nil {
		return fmt.Errorf("read sql: %w", err)
	}
	sql := strings.TrimRight(string(raw), "\n")
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	astJSON, err := astjson.Marshal(tree)
	if err != nil {
		return fmt.Errorf("marshal ast: %w", err)
	}
	formatted, err := formatter.FormatString(sql)
	if err != nil {
		return fmt.Errorf("format: %w", err)
	}
	// Emit the query alongside its AST and formatted form so the UI has one
	// source for all three.
	b, err := json.MarshalIndent(struct {
		SQL       string          `json:"sql"`
		Formatted string          `json:"formatted"`
		AST       json.RawMessage `json:"ast"`
	}{SQL: sql, Formatted: formatted, AST: astJSON}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	return os.WriteFile(os.Args[2], append(b, '\n'), 0o644) // #nosec G703 G306 -- output path is a CLI argument of this website build script; the generated JSON is a committed, public site asset
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen-sample-ast:", err)
		os.Exit(1)
	}
}
