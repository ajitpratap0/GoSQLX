// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only the owner may read, write and search the fixture directories.
const privateDirMode = 0o700

// writeRepo creates a small GoSQLX checkout with one package and the given page.
func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeRepoAt(t, root, files)
	return root
}

func writeRepoAt(t *testing.T, root string, files map[string]string) {
	t.Helper()
	repo, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	all := map[string]string{
		"go.mod":    "module " + modulePath + "\n\ngo 1.27\n",
		"README.md": "# Test\n\n```go\npackage main\n\nfunc main() {}\n```\n",
		"docs/x.md": "# Page\n",
		"pkg/demo/demo.go": "package demo\n\n// Options is copied into docs/api.\ntype Options struct{ Indent int }\n\n" +
			"func Run(o Options) error { return nil }\n",
	}
	for name, content := range files {
		all[name] = content
	}
	for name, content := range all {
		target := filepath.FromSlash(name)
		if err := repo.MkdirAll(filepath.Dir(target), privateDirMode); err != nil {
			t.Fatal(err)
		}
		if err := repo.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func goBlock(code string) string { return "```go\n" + code + "\n```\n" }

func TestRun(t *testing.T) {
	imports := "package main\n\nimport \"" + modulePath + "/pkg/demo\"\n\n"
	apiPage := "# Demo\n\nImport path: `" + modulePath + "/pkg/demo`\n\n"
	tests := []struct {
		name  string
		files map[string]string
		want  string // substring of the error, or "" for success
	}{
		{"valid program", map[string]string{"docs/x.md": goBlock(imports + "func main() { _ = demo.Run(demo.Options{Indent: 2}) }")}, ""},
		{"program that does not compile", map[string]string{"docs/x.md": "# Page\n\n" + goBlock(imports+"func main() { demo.Run() }")}, "docs/x.md:8"},
		{"program with an unused variable", map[string]string{"README.md": goBlock("package main\n\nfunc main() { x := 1 }")}, "README.md:4"},
		{"program with another module", map[string]string{"docs/x.md": goBlock("package main\n\nimport \"example.com/other\"\n\nfunc main() { other.Do() }")}, ""},
		{"files of one program", map[string]string{"docs/x.md": "Create `a.go`:\n\n" + goBlock("package main\n\nfunc main() { helper() }") +
			"\nCreate `b.go`:\n\n" + goBlock("package main\n\nfunc helper() {}")}, ""},
		{"snippet with an unknown name", map[string]string{"docs/x.md": "# Page\n\n" + goBlock("err := demo.Walk()")}, "docs/x.md:4: demo.Walk does not exist"},
		{"snippet with known names", map[string]string{"docs/x.md": goBlock("err := demo.Run(demo.Options{})")}, ""},
		{"snippet that shadows the package", map[string]string{"docs/x.md": goBlock("demo := load()\ndemo.Close()")}, ""},
		{"snippet marked as old", map[string]string{"docs/x.md": "<!-- old API -->\n" + goBlock("demo.Walk()")}, ""},
		{"other languages", map[string]string{"docs/x.md": "```text\ndemo.Walk()\n```\n"}, ""},
		{"API heading", map[string]string{"docs/api/demo.md": apiPage + "### `Run(o Options) error`\n"}, ""},
		{"unknown API heading", map[string]string{"docs/api/demo.md": apiPage + "### `Stop()`\n"}, "docs/api/demo.md:5: Stop does not exist in pkg/demo"},
		{"unknown struct field", map[string]string{"docs/api/demo.md": apiPage + goBlock("type Options struct {\n    Indent int\n    Width int\n}")},
			"docs/api/demo.md:8: Options.Width does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(writeRepo(t, tt.files), io.Discard)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.want != "" && err == nil:
				t.Fatalf("no error, want one with %q", tt.want)
			case tt.want != "" && !strings.Contains(err.Error(), tt.want):
				t.Fatalf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestRunWithoutPrograms(t *testing.T) {
	err := run(writeRepo(t, map[string]string{"README.md": "# Test\n"}), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "found no complete Go programs") {
		t.Fatalf("got %v, want an error about missing programs", err)
	}
}

// The checker reads nothing outside the repository, whether a page names a
// path with ".." or a link in the repository leads out of it.
func TestRunStaysInRepository(t *testing.T) {
	outside := t.TempDir()
	for name, content := range map[string]string{
		"page.md": goBlock("demo.Walk()"),
		"code.go": "package demo\n\nfunc Walk() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(outside, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("import path with parent directories", func(t *testing.T) {
		root := t.TempDir()
		rel, err := filepath.Rel(root, outside)
		if err != nil {
			t.Fatal(err)
		}
		page := "Import path: `" + modulePath + "/" + filepath.ToSlash(rel) + "`\n\n### `Walk()`\n"
		writeRepoAt(t, root, map[string]string{"docs/api/demo.md": page})
		if err := run(root, io.Discard); err == nil || !strings.Contains(err.Error(), "docs/api/demo.md: ") {
			t.Fatalf("got %v, want an error about the path in docs/api/demo.md", err)
		}
	})

	for link, target := range map[string]string{
		"docs/link.md":     "page.md",
		"docs/api/link.md": "page.md",
		"pkg/demo/link.go": "code.go",
		"go.mod":           "code.go",
		"pkg/demo/sub":     "",
	} {
		t.Run("link "+link, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"docs/api/demo.md":  "Import path: `" + modulePath + "/pkg/demo/sub`\n\n### `Walk()`\n",
				"pkg/demo/sub/x.go": "package sub\n\nfunc Walk() {}\n",
			})
			name := filepath.Join(root, filepath.FromSlash(link))
			if err := os.RemoveAll(name); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, target), name); err != nil {
				t.Skip("cannot create symbolic links:", err)
			}
			if err := run(root, io.Discard); err == nil || !strings.Contains(err.Error(), "escapes") {
				t.Fatalf("got %v, want an error about a path that escapes the repository", err)
			}
		})
	}

	t.Run("link within the repository", func(t *testing.T) {
		root := writeRepo(t, nil)
		if err := os.Symlink("x.md", filepath.Join(root, "docs", "link.md")); err != nil {
			t.Skip("cannot create symbolic links:", err)
		}
		if err := run(root, io.Discard); err != nil {
			t.Fatal(err)
		}
	})
}
