// Command gen-vscode-demo prints the data behind the editor on the VS Code
// page. It runs the language server the extension ships, sends it the requests
// an editor would send, and records the answers, so the page cannot show
// something the extension does not do.
//
// Usage: go run ./website/scripts/gen-vscode-demo
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/lsp"
)

const (
	uri = "file:///orders.sql"

	// The same query at each step of the page: with a typo, fixed, with one more
	// clause being typed, and finished but not yet formatted.
	typoSQL     = "select * form orders o\nwhere o.total > 100 and o.status = 'paid'"
	fixedSQL    = "select * from orders o\nwhere o.total > 100 and o.status = 'paid'"
	typed       = "o"
	finishedSQL = fixedSQL + "\norder by o.total desc"
)

type message struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// ask opens sql in a fresh server and returns the diagnostics published for
// it. When method is set, it also sends that request and decodes the answer.
func ask(sql, lintProfile, method string, params map[string]any, result any) ([]lsp.Diagnostic, error) {
	var in, out bytes.Buffer
	send := func(id int, method string, params any) error {
		m := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if id > 0 {
			m["id"] = id
		}
		b, err := json.Marshal(m)
		if err != nil {
			return fmt.Errorf("marshal %s: %w", method, err)
		}
		fmt.Fprintf(&in, "Content-Length: %d\r\n\r\n%s", len(b), b)
		return nil
	}
	document := map[string]any{"uri": uri, "languageId": "sql", "version": 1, "text": sql}
	err := errors.Join(
		send(1, "initialize", map[string]any{"initializationOptions": map[string]any{"lintProfile": lintProfile}}),
		send(0, "initialized", map[string]any{}),
		send(0, "textDocument/didOpen", map[string]any{"textDocument": document}),
	)
	if method != "" {
		params["textDocument"] = map[string]any{"uri": uri}
		err = errors.Join(err, send(2, method, params))
	}
	if err != nil {
		return nil, err
	}
	if err := lsp.NewServer(&in, &out, log.New(io.Discard, "", 0)).Run(); err != nil {
		return nil, fmt.Errorf("language server: %w", err)
	}

	var diagnostics []lsp.Diagnostic
	published, answered := false, method == ""
	r := bufio.NewReader(&out)
	for {
		header, err := textproto.NewReader(r).ReadMIMEHeader()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read header: %w", err)
		}
		n, err := strconv.Atoi(header.Get("Content-Length"))
		if err != nil {
			return nil, fmt.Errorf("content length: %w", err)
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("read body: %w", err)
		}
		var m message
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, fmt.Errorf("decode message: %w", err)
		}
		switch {
		case m.Error != nil:
			return nil, fmt.Errorf("server error: %s", m.Error)
		case m.Method == "textDocument/publishDiagnostics":
			var p lsp.PublishDiagnosticsParams
			if err := json.Unmarshal(m.Params, &p); err != nil {
				return nil, fmt.Errorf("decode diagnostics: %w", err)
			}
			diagnostics, published = p.Diagnostics, true
		case m.ID == 2:
			if err := json.Unmarshal(m.Result, result); err != nil {
				return nil, fmt.Errorf("decode %s: %w", method, err)
			}
			answered = true
		}
	}
	if !published || !answered {
		return nil, fmt.Errorf("no complete answer for %q (method %q)", sql, method)
	}
	return diagnostics, nil
}

// position returns the zero-based line and character of offset. The demo text is ASCII.
func position(sql string, offset int) lsp.Position {
	before := sql[:offset]
	return lsp.Position{Line: strings.Count(before, "\n"), Character: offset - strings.LastIndex(before, "\n") - 1}
}

// problem is one row of the editor's Problems panel. Positions are zero-based.
type problem struct {
	Line  int    `json:"line"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	Error bool   `json:"error"`
	Code  string `json:"code"`
	Text  string `json:"text"`
}

// syntaxPrefix is the part of a syntax error that repeats its own position.
// The page shows the position in its own column, so it is left out there.
var syntaxPrefix = regexp.MustCompile(`^.*Error (E\d+) at line \d+, column \d+: `)

func problems(sql, lintProfile string) ([]problem, error) {
	diagnostics, err := ask(sql, lintProfile, "", nil, nil)
	if err != nil {
		return nil, err
	}
	out := make([]problem, 0, len(diagnostics))
	for _, d := range diagnostics {
		text, _, _ := strings.Cut(d.Message, "\n")
		code, _ := d.Code.(string)
		if m := syntaxPrefix.FindStringSubmatch(text); m != nil {
			code, text = m[1], text[len(m[0]):]
		}
		out = append(out, problem{
			Line: d.Range.Start.Line, Start: d.Range.Start.Character, End: d.Range.End.Character,
			Error: d.Severity == lsp.SeverityError, Code: code, Text: text,
		})
	}
	return out, nil
}

// state is the file as the editor shows it: its text and the problems in it.
type state struct {
	SQL      string    `json:"sql"`
	Problems []problem `json:"problems"`
}

func newState(sql, lintProfile string) (state, error) {
	p, err := problems(sql, lintProfile)
	return state{SQL: sql, Problems: p}, err
}

type hover struct {
	Word    string `json:"word"`
	Summary string `json:"summary"`
	Example string `json:"example"`
}

// hoverText splits the server's Markdown: "**WORD** - summary", then a SQL block.
var hoverText = regexp.MustCompile("(?s)^\\*\\*[^*]+\\*\\* - ([^\n]+)\n\n```sql\n(.+?)\n```")

// hovers asks for help on every word of sql and keeps those that have some.
func hovers(sql string) ([]hover, error) {
	out := []hover{}
	for _, at := range regexp.MustCompile(`\w+`).FindAllStringIndex(sql, -1) {
		var h lsp.Hover
		params := map[string]any{"position": position(sql, at[0])}
		if _, err := ask(sql, "off", "textDocument/hover", params, &h); err != nil {
			return nil, err
		}
		if m := hoverText.FindStringSubmatch(h.Contents.Value); m != nil {
			out = append(out, hover{Word: sql[at[0]:at[1]], Summary: m[1], Example: m[2]})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no word has hover help")
	}
	return out, nil
}

type suggestion struct {
	Label  string `json:"label"`
	Detail string `json:"detail"`
	// After is the file once the suggestion is accepted.
	After state `json:"after"`
}

// suggestions returns the completions that start with the typed letters, which
// is the list an editor narrows the server's answer down to.
func suggestions(before, typed string) ([]suggestion, error) {
	sql := before + typed
	var list lsp.CompletionList
	params := map[string]any{"position": position(sql, len(sql))}
	if _, err := ask(sql, "off", "textDocument/completion", params, &list); err != nil {
		return nil, err
	}
	out := []suggestion{}
	for _, item := range list.Items {
		if !strings.HasPrefix(strings.ToLower(item.Label), typed) {
			continue
		}
		text := item.InsertText
		if text == "" {
			text = item.Label
		}
		after, err := newState(before+text, "off")
		if err != nil {
			return nil, err
		}
		out = append(out, suggestion{Label: item.Label, Detail: item.Detail, After: after})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no completion starts with %q", typed)
	}
	return out, nil
}

func format(sql string) (string, error) {
	var edits []lsp.TextEdit
	params := map[string]any{"options": lsp.FormattingOptions{TabSize: 2, InsertSpaces: true}}
	if _, err := ask(sql, "off", "textDocument/formatting", params, &edits); err != nil {
		return "", err
	}
	if len(edits) != 1 {
		return "", fmt.Errorf("expected one whole-document edit, got %d", len(edits))
	}
	return edits[0].NewText, nil
}

// manifest holds the facts the page takes from the extension's own package.json.
type manifest struct {
	MinVSCode string   `json:"minVSCode"`
	Dialects  []string `json:"dialects"`
}

func readManifest(path string) (manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return manifest{}, err
	}
	var pkg struct {
		Engines struct {
			VSCode string `json:"vscode"`
		} `json:"engines"`
		Contributes struct {
			Configuration struct {
				Properties map[string]struct {
					Enum []string `json:"enum"`
				} `json:"properties"`
			} `json:"configuration"`
		} `json:"contributes"`
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		return manifest{}, fmt.Errorf("%s: %w", path, err)
	}
	m := manifest{
		MinVSCode: strings.TrimSuffix(strings.TrimPrefix(pkg.Engines.VSCode, "^"), ".0"),
		Dialects:  pkg.Contributes.Configuration.Properties["gosqlx.dialect"].Enum,
	}
	if m.MinVSCode == "" || len(m.Dialects) == 0 {
		return manifest{}, fmt.Errorf("%s: no VS Code version or dialect list", path)
	}
	return m, nil
}

type demo struct {
	Extension   manifest         `json:"extension"`
	Typo        state            `json:"typo"`
	Fixed       state            `json:"fixed"`
	Hovers      []hover          `json:"hovers"`
	Typing      state            `json:"typing"`
	Suggestions []suggestion     `json:"suggestions"`
	Lint        map[string]state `json:"lint"`
	// Formatted is the file after Format SQL, checked with the full lint profile.
	Formatted state `json:"formatted"`
}

func build() (*demo, error) {
	d := &demo{Lint: map[string]state{}}
	var err error
	if d.Extension, err = readManifest("vscode-extension/package.json"); err != nil {
		return nil, err
	}
	if d.Typo, err = newState(typoSQL, "off"); err != nil {
		return nil, err
	}
	if len(d.Typo.Problems) == 0 {
		return nil, errors.New("the typo produced no diagnostic")
	}
	if d.Fixed, err = newState(fixedSQL, "off"); err != nil {
		return nil, err
	}
	if d.Hovers, err = hovers(fixedSQL); err != nil {
		return nil, err
	}
	if d.Typing, err = newState(fixedSQL+"\n"+typed, "off"); err != nil {
		return nil, err
	}
	if d.Suggestions, err = suggestions(fixedSQL+"\n", typed); err != nil {
		return nil, err
	}
	for _, profile := range []string{"off", "core", "full"} {
		if d.Lint[profile], err = newState(finishedSQL, profile); err != nil {
			return nil, err
		}
	}
	formatted, err := format(finishedSQL)
	if err != nil {
		return nil, err
	}
	d.Formatted, err = newState(formatted, "full")
	return d, err
}

func run() error {
	d, err := build()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen-vscode-demo:", err)
		os.Exit(1)
	}
}
