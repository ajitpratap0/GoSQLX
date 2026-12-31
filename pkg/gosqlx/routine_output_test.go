// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/goldens"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Pin the public outputs from c00dfe0d, including errors and the original
// file boundaries. The per-statement goldens use a separate corpus splitter.
func TestRoutineOutputs(t *testing.T) {
	want := map[keywords.SQLDialect][4]string{
		"mysql": {
			"753075e1ec0ea35a35c43dcc667f02c54ad074d1146e9bd578888dab0369f33b",
			"f044a0c792e70ad7977e93f6260663c8414aa09958d73d2dd57541c2bbd9ae4b",
			"b95facd11ab9b3800e1bcd65f45c8b0452e7a7961d41fb444bd26139349d0871",
			"cc50e23ee10f3f01255207458c8d3b6e16f5fe407d80843b1f398c4674c5bfdc",
		},
		"mariadb": {
			"b5ddcaae9391d977977979941f815f06b29fd57a4ed6b903619aae0dd99f399e",
			"d5754ec1137883799b97090262004a3438b6d16f190ee2d3f678d79085cf9f65",
			"123fc81f32dd4b8dbc746f3a2bc2dbdff8615153482dc7de5abd5c80b882d6fc",
			"1b4eb5217663bfff896583fdbd5cdb055300cb474da3157a15f9d63645a420f2",
		},
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		files, err := filepath.Glob("../../testdata/realworld/" + string(d) + "/*.sql")
		if err != nil || len(files) == 0 {
			t.Fatalf("%s corpus: %v", d, err)
		}
		split, format, fp, tr := sha256.New(), sha256.New(), sha256.New(), sha256.New()
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			statements := gosqlx.SplitStatements(string(data), string(d))
			fmt.Fprintf(split, "%q\n", statements)
			for _, sql := range statements {
				out, err := gosqlx.FormatWithDialect(sql, gosqlx.FormatOptions{}, d)
				fmt.Fprintf(format, "%q %v\n", out, err)
				for _, mode := range []fingerprint.Mode{fingerprint.ModeLegacy, fingerprint.ModeTokens, fingerprint.ModeFolded} {
					out, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: mode, Dialect: d})
					fmt.Fprintf(fp, "%q %v\n", out, err)
				}
				for _, to := range goldens.TranspileDialects() {
					out, err := transpiler.Transpile(sql, d, to)
					fmt.Fprintf(tr, "%q %v\n", out, err)
				}
			}
		}
		for i, hash := range [][]byte{split.Sum(nil), format.Sum(nil), fp.Sum(nil), tr.Sum(nil)} {
			if got := fmt.Sprintf("%x", hash); got != want[d][i] {
				t.Errorf("%s %s changed: %s", d, []string{"split", "format", "fingerprint", "transpile"}[i], got)
			}
		}
	}
}
