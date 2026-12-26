// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Command check-doc-examples keeps the Go code in README.md and docs/ in step
// with the library.
//
// Complete programs (fenced go blocks with a package clause) are written to a
// temporary module that points at this checkout and checked with go vet, which
// type-checks them. Files of one program that a page introduces one at a time
// ("Create `config.go`:") are checked together. Programs that import a module
// other than GoSQLX, such as the "before" half of a migration guide, are
// skipped.
//
// Shorter snippets cannot be compiled on their own. For those, every name used
// from a GoSQLX package (metrics.GetStats) has to exist. A snippet that shows an
// old API on purpose, in an upgrade guide, is marked by the line
// "<!-- old API -->" above it and is not checked.
//
// The package pages in docs/api/ have one heading for each function, method and
// type, and copy the main types. Each heading, struct field, interface method
// and constant has to exist in the package the page documents.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const modulePath = "github.com/ajitpratap0/GoSQLX"

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "check-doc-examples:", err)
		os.Exit(1)
	}
}

// block is one fenced go block of a Markdown file.
type block struct {
	doc      string // path of the Markdown file, relative to the root
	line     int    // line of the first line of code
	code     string
	fileName string // from "Create `name.go`:" above the block, else ""
	oldAPI   bool   // marked "<!-- old API -->"
}

func run(root string, out io.Writer) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	// Markdown pages name the package directories to read. An os.Root keeps
	// those paths, and any symbolic link, inside the repository.
	dir, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	repo := dir.FS()
	docs, err := markdownFiles(repo)
	if err != nil {
		return err
	}
	var programs [][]block
	var snippets []block
	skipped := 0
	for _, doc := range docs {
		src, err := fs.ReadFile(repo, doc)
		if err != nil {
			return err
		}
		complete, partial := split(goBlocks(doc, string(src)))
		snippets = append(snippets, partial...)
		for _, program := range group(complete) {
			if importsOtherModule(program) {
				skipped++
				continue
			}
			programs = append(programs, program)
		}
	}
	if len(programs) == 0 {
		return errors.New("found no complete Go programs in README.md or docs/")
	}

	exports, err := packageExports(repo)
	if err != nil {
		return err
	}
	problems, err := unknownHeadings(repo)
	if err != nil {
		return err
	}
	for _, s := range snippets {
		problems = append(problems, unknownNames(s, exports)...)
	}
	vetOutput, vetErr := vet(root, repo, programs)
	if vetErr != nil {
		problems = append(problems, vetOutput)
	}
	if len(problems) > 0 {
		return fmt.Errorf("the Go examples do not match the library:\n%s", strings.Join(problems, "\n"))
	}
	_, err = fmt.Fprintf(out, "%d programs compile, %d snippets use existing names (%d programs with other modules skipped)\n",
		len(programs), len(snippets), skipped)
	return err
}

func markdownFiles(repo fs.FS) ([]string, error) {
	files := []string{"README.md"}
	err := fs.WalkDir(repo, "docs", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && path.Ext(p) == ".md" {
			files = append(files, p)
		}
		return err
	})
	return files, err
}

var createFile = regexp.MustCompile("^(?:#+ )?Create `([a-z0-9_]+\\.go)`")

// goBlocks returns the fenced go blocks of a Markdown file.
func goBlocks(doc, src string) []block {
	var blocks []block
	var code []string
	var fence, previous, name string
	inGo, oldAPI := false, false
	start := 0
	for i, line := range strings.Split(src, "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case fence == "" && strings.HasPrefix(trimmed, "```"):
			info := strings.TrimLeft(trimmed, "`")
			fence = trimmed[:len(trimmed)-len(info)]
			language, _, _ := strings.Cut(strings.TrimSpace(info), " ")
			inGo = language == "go"
			start, code, name = i+2, nil, ""
			oldAPI = previous == "<!-- old API -->"
			if m := createFile.FindStringSubmatch(previous); m != nil {
				name = m[1]
			}
		case fence != "" && trimmed == fence:
			if inGo {
				blocks = append(blocks, block{doc, start, strings.Join(code, "\n") + "\n", name, oldAPI})
			}
			fence, previous = "", ""
		case fence != "":
			code = append(code, line)
		case trimmed != "":
			previous = trimmed
		}
	}
	return blocks
}

// split separates complete files from snippets.
func split(blocks []block) (complete, snippets []block) {
	for _, b := range blocks {
		if firstToken(b.code) == token.PACKAGE {
			complete = append(complete, b)
		} else if !b.oldAPI {
			snippets = append(snippets, b)
		}
	}
	return complete, snippets
}

func firstToken(code string) token.Token {
	var s scanner.Scanner
	s.Init(token.NewFileSet().AddFile("", -1, len(code)), []byte(code), nil, 0)
	_, tok, _ := s.Scan()
	return tok
}

// group returns the files of each program. Consecutive named files with
// different names form one program; every unnamed block is its own.
func group(blocks []block) [][]block {
	var programs [][]block
	names := map[string]bool{}
	for _, b := range blocks {
		if b.fileName != "" && len(names) > 0 && !names[b.fileName] {
			programs[len(programs)-1] = append(programs[len(programs)-1], b)
			names[b.fileName] = true
			continue
		}
		programs = append(programs, []block{b})
		clear(names)
		if b.fileName != "" {
			names[b.fileName] = true
		}
	}
	return programs
}

// importsOtherModule reports whether a program needs a module other than
// GoSQLX: an import path whose first element has a dot.
func importsOtherModule(program []block) bool {
	for _, b := range program {
		// A file with a syntax error is kept, so that go vet reports it.
		file, _ := parser.ParseFile(token.NewFileSet(), "", b.code, parser.ImportsOnly)
		if file == nil {
			continue
		}
		for _, spec := range file.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			if strings.Contains(first, ".") && p != modulePath && !strings.HasPrefix(p, modulePath+"/") {
				return true
			}
		}
	}
	return false
}

var (
	goDirective = regexp.MustCompile(`(?m)^go .*$`)
	testFile    = regexp.MustCompile(`(?m)^package \w+_test$|\*testing\.T\)`)
	tempPaths   = regexp.MustCompile(`(?m)^#.*\n|\bp\d{3,}-\d+[/\\]`)
)

// vet type-checks the programs in a temporary module. Positions in its output
// are lines of the Markdown files.
func vet(root string, repo fs.FS, programs [][]block) (string, error) {
	dir, err := os.MkdirTemp("", "doc-examples-")
	if err != nil {
		return err.Error(), err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	module, err := os.OpenRoot(dir)
	if err != nil {
		return err.Error(), err
	}
	defer func() { _ = module.Close() }()

	goMod, err := fs.ReadFile(repo, "go.mod")
	if err != nil {
		return err.Error(), err
	}
	goVersion := goDirective.Find(goMod)
	files := map[string]string{
		"go.mod": fmt.Sprintf("module docexamples\n\n%s\n\nrequire %s v0.0.0\n\nreplace %s => %s\n",
			goVersion, modulePath, modulePath, strconv.Quote(filepath.ToSlash(root))),
	}
	if goSum, err := fs.ReadFile(repo, "go.sum"); err == nil {
		files["go.sum"] = string(goSum)
	}
	for i, program := range programs {
		programDir, err := os.MkdirTemp(dir, fmt.Sprintf("p%03d-", i))
		if err != nil {
			return err.Error(), err
		}
		for _, b := range program {
			name := b.fileName
			if name == "" {
				name = "example.go"
				if testFile.MatchString(b.code) {
					name = "example_test.go"
				}
			}
			if !filepath.IsLocal(name) || filepath.Base(name) != name {
				err := fmt.Errorf("invalid example file name %q", name)
				return err.Error(), err
			}
			files[filepath.Join(filepath.Base(programDir), name)] = fmt.Sprintf("//line %s:%d\n%s", b.doc, b.line, b.code)
		}
	}
	for name, content := range files {
		if err := module.WriteFile(name, []byte(content), 0o600); err != nil {
			return err.Error(), err
		}
	}

	cmd := exec.Command("go", "vet", "-mod=mod", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	output, err := cmd.CombinedOutput()
	if err != nil && len(output) == 0 {
		output = []byte(err.Error())
	}
	// Remove the random program directory from "vet: p012-123/docs/X.md:7: ..."
	// and drop the corresponding "# docexamples/p012-123" headers.
	output = tempPaths.ReplaceAll(output, nil)
	return string(bytes.TrimSpace(output)), err
}

// packageExports maps the name of each public GoSQLX package to its exported
// package-level names. Packages that share a name share a set.
func packageExports(repo fs.FS) (map[string]map[string]bool, error) {
	exports := map[string]map[string]bool{
		// Examples also use the standard library's errors package.
		"errors": {"As": true, "AsType": true, "ErrUnsupported": true, "Is": true, "Join": true, "New": true, "Unwrap": true},
	}
	err := fs.WalkDir(repo, "pkg", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "internal" {
				return fs.SkipDir
			}
			return nil
		}
		if path.Ext(p) != ".go" || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		file, err := parseFile(repo, p)
		if err != nil {
			return err
		}
		names := exports[file.Name.Name]
		if names == nil {
			names = map[string]bool{}
			exports[file.Name.Name] = names
		}
		for _, decl := range file.Decls {
			addNames(names, decl)
		}
		return nil
	})
	// Shared with a standard library package that examples use far more often.
	delete(exports, "testing")
	delete(exports, "sql")
	return exports, err
}

func parseFile(repo fs.FS, name string) (*ast.File, error) {
	src, err := fs.ReadFile(repo, name)
	if err != nil {
		return nil, err
	}
	return parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
}

func addNames(names map[string]bool, decl ast.Decl) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil {
			names[d.Name.Name] = true
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				names[s.Name.Name] = true
			case *ast.ValueSpec:
				for _, name := range s.Names {
					names[name.Name] = true
				}
			}
		}
	}
}

// unknownNames reports each pkg.Name in a snippet where pkg is a GoSQLX
// package without that name. A package name the snippet also declares as a
// variable (ast, err := gosqlx.Parse(sql)) is not checked. Declarations are
// guessed from the next token, so a few wrong names can go unreported, but a
// correct snippet is not rejected.
func unknownNames(b block, exports map[string]map[string]bool) []string {
	type item struct {
		pos token.Pos
		tok token.Token
		lit string
	}
	file := token.NewFileSet().AddFile("", -1, len(b.code))
	var s scanner.Scanner
	s.Init(file, []byte(b.code), func(token.Position, string) {}, 0)
	var items []item
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		items = append(items, item{pos, tok, lit})
	}
	at := func(i int) item {
		if i < 0 || i >= len(items) {
			return item{}
		}
		return items[i]
	}

	declared := map[string]bool{}
	for i, it := range items {
		next := at(i + 1).tok
		if it.tok == token.IDENT && at(i-1).tok != token.PERIOD &&
			slices.Contains([]token.Token{token.DEFINE, token.ASSIGN, token.COMMA, token.MUL, token.IDENT}, next) {
			declared[it.lit] = true
		}
	}

	var problems []string
	for i, it := range items {
		name := at(i + 2)
		if it.tok != token.IDENT || at(i-1).tok == token.PERIOD || at(i+1).tok != token.PERIOD ||
			name.tok != token.IDENT || !token.IsExported(name.lit) || declared[it.lit] {
			continue
		}
		if names, ok := exports[it.lit]; ok && !names[name.lit] {
			problems = append(problems, fmt.Sprintf("%s:%d: %s.%s does not exist", b.doc, b.line+file.Line(it.pos)-1, it.lit, name.lit))
		}
	}
	return problems
}

var (
	importLine = regexp.MustCompile("(?m)^Import path: `" + regexp.QuoteMeta(modulePath) + "/([^`]+)`")
	// "### `Name(args) result`", "### `(r *T) Name(args)`", "### `Name` (note)"
	apiHeading = regexp.MustCompile("(?m)^#{3,4} `(?:\\([^)]*\\) )?([A-Za-z_]\\w*)(?:[^\\w.`][^`]*)?`")
)

// unknownHeadings reports headings of docs/api pages that name something the
// documented package does not have.
func unknownHeadings(repo fs.FS) ([]string, error) {
	pages, err := fs.Glob(repo, "docs/api/*.md")
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, page := range pages {
		src, err := fs.ReadFile(repo, page)
		if err != nil {
			return nil, err
		}
		m := importLine.FindSubmatch(src)
		if m == nil {
			continue
		}
		names, err := declaredNames(repo, string(m[1]))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", page, err)
		}
		for _, h := range apiHeading.FindAllSubmatchIndex(src, -1) {
			if name := string(src[h[2]:h[3]]); !names[name] {
				problems = append(problems, fmt.Sprintf("%s:%d: %s does not exist in %s",
					page, 1+bytes.Count(src[:h[0]], []byte("\n")), name, m[1]))
			}
		}
		for _, b := range goBlocks(page, string(src)) {
			problems = append(problems, unknownDeclarations(b, names)...)
		}
	}
	return problems, nil
}

// unknownDeclarations checks the types and constants a docs/api page copies
// from the package: each constant, and each field of a struct or method of an
// interface, has to exist.
func unknownDeclarations(b block, names map[string]bool) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", "package p;"+b.code, parser.SkipObjectResolution)
	if err != nil {
		return nil // statements rather than declarations
	}
	var problems []string
	check := func(name string, pos token.Pos) {
		if !names[name] {
			problems = append(problems, fmt.Sprintf("%s:%d: %s does not exist", b.doc, b.line+fset.Position(pos).Line-1, name))
		}
	}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				for name, pos := range members(s) {
					check(s.Name.Name+"."+name, pos)
				}
			case *ast.ValueSpec:
				for _, name := range s.Names {
					check(name.Name, name.Pos())
				}
			}
		}
	}
	slices.Sort(problems)
	return problems
}

// members returns the named fields of a struct type or methods of an interface.
func members(spec *ast.TypeSpec) map[string]token.Pos {
	var list *ast.FieldList
	switch t := spec.Type.(type) {
	case *ast.StructType:
		list = t.Fields
	case *ast.InterfaceType:
		list = t.Methods
	default:
		return nil
	}
	found := map[string]token.Pos{}
	for _, field := range list.List {
		for _, name := range field.Names {
			found[name.Name] = name.Pos()
		}
	}
	return found
}

// declaredNames returns the package-level names and methods declared in the non-test files of dir and its sub-packages.
func declaredNames(repo fs.FS, dir string) (map[string]bool, error) {
	names := map[string]bool{}
	err := fs.WalkDir(repo, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".go" || strings.HasSuffix(p, "_test.go") {
			return err
		}
		file, err := parseFile(repo, p)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				names[n.Name.Name] = true
				return false
			case *ast.GenDecl:
				addNames(names, n)
			case *ast.TypeSpec:
				for member := range members(n) {
					names[n.Name.Name+"."+member] = true
				}
			}
			return true
		})
		return nil
	})
	return names, err
}
