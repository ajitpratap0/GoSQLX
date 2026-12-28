// Command gen-home-demos writes the data behind the homepage's two animated
// demos: the tokens and AST of one short query, and one MySQL query translated
// to every dialect. All of it is real GoSQLX output, so the page cannot show
// something the library does not produce.
//
// Usage: go run ./website/scripts/gen-home-demos <out-json>
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/ajitpratap0/GoSQLX/internal/astjson"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

const (
	parseSQL     = "SELECT name FROM users WHERE age > 18"
	transpileSQL = "SELECT `name`, IFNULL(`city`, 'unknown') AS city FROM `users` ORDER BY `name` LIMIT 10"
)

// Every key matches a dialect in website/src/components/home/DialectShowcase.tsx.
var targets = []keywords.SQLDialect{
	keywords.DialectPostgreSQL,
	keywords.DialectMySQL,
	keywords.DialectMariaDB,
	keywords.DialectSQLServer,
	keywords.DialectOracle,
	keywords.DialectSQLite,
	keywords.DialectSnowflake,
	keywords.DialectClickHouse,
}

type token struct {
	Text string `json:"text"`
	Type string `json:"type"`
	// Start is the 0-based byte offset in the (single-line) query.
	Start int `json:"start"`
}

type parseDemo struct {
	SQL    string          `json:"sql"`
	Tokens []token         `json:"tokens"`
	AST    json.RawMessage `json:"ast"`
}

type transpileDemo struct {
	SQL     string            `json:"sql"`
	Outputs map[string]string `json:"outputs"`
}

func buildParse() (parseDemo, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	spans, err := tkz.Tokenize([]byte(parseSQL))
	if err != nil {
		return parseDemo{}, fmt.Errorf("tokenize: %w", err)
	}
	demo := parseDemo{SQL: parseSQL}
	for _, s := range spans {
		if s.Token.Type == models.TokenTypeEOF {
			continue
		}
		start, end := s.Start.Column-1, s.End.Column-1
		demo.Tokens = append(demo.Tokens, token{Text: parseSQL[start:end], Type: s.Token.Type.String(), Start: start})
	}
	tree, err := gosqlx.Parse(parseSQL)
	if err != nil {
		return parseDemo{}, fmt.Errorf("parse: %w", err)
	}
	if demo.AST, err = astjson.Marshal(tree); err != nil {
		return parseDemo{}, fmt.Errorf("marshal ast: %w", err)
	}
	return demo, nil
}

func buildTranspile() (transpileDemo, error) {
	demo := transpileDemo{SQL: transpileSQL, Outputs: make(map[string]string, len(targets))}
	for _, to := range targets {
		out, err := gosqlx.Transpile(transpileSQL, keywords.DialectMySQL, to)
		if err != nil {
			return transpileDemo{}, fmt.Errorf("transpile to %s: %w", to, err)
		}
		demo.Outputs[string(to)] = out
	}
	return demo, nil
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: gen-home-demos <out-json>")
	}
	parse, err := buildParse()
	if err != nil {
		return err
	}
	transpile, err := buildTranspile()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(struct {
		Parse     parseDemo     `json:"parse"`
		Transpile transpileDemo `json:"transpile"`
	}{parse, transpile}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	return os.WriteFile(os.Args[1], append(b, '\n'), 0o644) // #nosec G703 G306 -- output path is a CLI argument of this website build script; the generated JSON is a committed, public site asset
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen-home-demos:", err)
		os.Exit(1)
	}
}
