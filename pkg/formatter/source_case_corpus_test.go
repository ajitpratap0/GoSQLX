// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sourceCaseCorpus returns the testdata/**/*.sql files keyed by path
// relative to testdata, with CRLF line endings normalized.
func sourceCaseCorpus(t testing.TB) map[string]string {
	t.Helper()
	files, err := readSQLCorpus(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	return files
}

// readSQLCorpus reads the *.sql files under dir, keyed by path relative to
// dir, through an os.Root: a symlink may point at another file of the
// corpus, but one that leads out of dir is an error, so the oracle never
// reads outside testdata.
func readSQLCorpus(dir string) (map[string]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files := map[string]string{}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(name, ".sql") {
			return nil
		}
		data, err := root.ReadFile(name)
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		files[name] = strings.ReplaceAll(string(data), "\r\n", "\n")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func TestReadSQLCorpusStaysInRoot(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.sql")
	if err := os.WriteFile(outside, []byte("select secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.sql"), []byte("select 1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("sub", "a.sql"), filepath.Join(root, "in.sql")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	files, err := readSQLCorpus(root)
	if err != nil {
		t.Fatalf("corpus with an in-root symlink: %v", err)
	}
	if len(files) != 2 || files["sub/a.sql"] != "select 1\n" || files["in.sql"] != "select 1\n" {
		t.Fatalf("got %q", files)
	}
	for _, target := range []string{outside, filepath.Join("..", filepath.Base(filepath.Dir(outside)), "secret.sql")} {
		link := filepath.Join(root, "sub", "out.sql")
		_ = os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		files, err := readSQLCorpus(root)
		if err == nil {
			t.Fatalf("symlink to %s: read %q", target, files)
		}
		if strings.Contains(fmt.Sprint(files), "secret") {
			t.Fatalf("symlink to %s: leaked %q", target, files)
		}
	}
}
