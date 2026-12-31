// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/goldens"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/safety"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestPostgreSQLRoutineAnalysis(t *testing.T) {
	const sql = `CREATE PROCEDURE p(IN arg integer) LANGUAGE plpgsql AS $$
DECLARE v integer;
BEGIN
  SELECT id INTO STRICT v FROM items WHERE flag = ArG;
  DECLARE inner_name integer; BEGIN
    PERFORM abs(V + inner_name) FROM items;
    PERFORM items.arg FROM items;
  END;
  PERFORM inner_name;
  UPDATE items SET value = v;
END; $$;`
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	wantTables := []string{"items"}
	wantColumns := []string{"arg", "flag", "id", "inner_name", "value"}
	wantQualified := []gosqlx.QualifiedName{{Name: "flag"}, {Name: "id"}, {Name: "inner_name"}, {Name: "value"}, {Table: "items", Name: "arg"}}
	if got := gosqlx.ExtractTables(tree); !reflect.DeepEqual(got, wantTables) {
		t.Errorf("tables = %v, want %v", got, wantTables)
	}
	if got := gosqlx.ExtractColumns(tree); !reflect.DeepEqual(got, wantColumns) {
		t.Errorf("columns = %v, want %v", got, wantColumns)
	}
	if got := gosqlx.ExtractColumnsQualified(tree); !reflect.DeepEqual(got, wantQualified) {
		t.Errorf("qualified columns = %v, want %v", got, wantQualified)
	}
	if got := gosqlx.ExtractFunctions(tree); !reflect.DeepEqual(got, []string{"abs"}) {
		t.Errorf("functions = %v", got)
	}
	selects := 0
	ast.Inspect(tree, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectStatement); ok {
			selects++
			if extras := s.DialectExtras(); extras.Into != nil {
				t.Errorf("SQL SELECT has an INTO clause: %+v", extras.Into)
			}
		}
		return true
	})
	if selects != 4 || len(tree.UncheckedStatements()) != 0 {
		t.Errorf("SELECT count %d, unchecked %+v", selects, tree.UncheckedStatements())
	}
	lint := linter.New(safety.NewUpdateWithoutWhereRule(), safety.NewSelectIntoOutfileRule())
	lint.SetDialect(keywords.DialectPostgreSQL)
	result := lint.LintString(sql, "routine.sql")
	if v := result.Violations; result.Error != nil || result.SyntaxError() != nil || len(v) != 1 || v[0].Rule != "L012" || v[0].Location.Line != 10 || v[0].Location.Column != 3 {
		t.Errorf("lint found %+v, error %v", v, result.Error)
	}
}

const routineSecuritySQL = `CREATE PROCEDURE p() LANGUAGE SQL BEGIN ATOMIC
  SELECT 1 INTO OUTFILE '/tmp/routine-output';
  CALL sys.exec('echo hello');
  SELECT SLEEP(1);
END;`

func TestPostgreSQLRoutineSecurity(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectRedshift} {
		for _, tc := range []struct {
			name, sql string
			columns   []int
		}{
			{"atomic", routineSecuritySQL, []int{129, 57, 102}},
			{"quoted", `CREATE PROCEDURE p() AS 'BEGIN SELECT 1 INTO OUTFILE ''file''; CALL sys.exec(''email''); PERFORM SLEEP(1); END;' LANGUAGE plpgsql`, []int{98, 41, 73}},
			{"dollar", `CREATE PROCEDURE p() AS $$ BEGIN SELECT 1 INTO OUTFILE 'file'; CALL sys.exec('email'); PERFORM SLEEP(1); END; $$ LANGUAGE plpgsql`, nil},
		} {
			t.Run(string(d)+"/"+tc.name, func(t *testing.T) {
				tree, err := gosqlx.ParseWithDialect(tc.sql, d)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(tree)
				u, ok := tree.Statements[0].(*ast.UtilityStatement)
				if !ok || u.Body == nil {
					t.Fatalf("expected parsed routine body, got %T", tree.Statements[0])
				}
				findings := security.NewScanner().Scan(tree).Findings
				if len(findings) != len(tc.columns) {
					t.Fatalf("findings = %+v, want %d", findings, len(tc.columns))
				}
				patterns := []security.PatternType{security.PatternTimeBased, security.PatternOutOfBand, security.PatternDangerousFunc}
				for i, f := range findings {
					if f.Pattern != patterns[i] || f.Line != 1 || f.Column != tc.columns[i] {
						t.Errorf("finding %d = %+v, want %s at 1:%d", i, f, patterns[i], tc.columns[i])
					}
				}
			})
		}
	}
}

// Pin the public results from c00dfe0d, including failures. Redshift has no
// realworld directory at that revision, so its input includes local fixtures.
func TestPostgreSQLRoutineOutputs(t *testing.T) {
	want := map[keywords.SQLDialect][5]string{
		keywords.DialectPostgreSQL: {
			"e87b0e018d1f489450689cd462430fbde224bf0ec1dd29a424fc390e55929572",
			"43587faa6a4d006c3ddce32eb94a3f4d81a05786279ecc6889c96ac29ecd7c57",
			"381b74ae2c6139da4ec49dc384b96e74ed8c06e95f6ac9bc7d5f43a0a14388eb",
			"d64898347cae4d5e4b9d5917b5aa07e188a6b0f7ea3effcc55ba12347021e869",
			"dee1de587e83e0c00cbb89c6e148bccb850b2099da3606a366fedd185c2de441",
		},
		keywords.DialectRedshift: {
			"706e3f7272645e3bfc2122092f3a1fb92a54b00b88276b6f032eddddb43d4021",
			"cc42691e4c556c88aede3cedcdd53d220f3f23484b5d58287fb16b56a7bd911a",
			"b87ce732fcfe7746a625a9a0b73446f9f5d0564b311228a058f04c8d7810f968",
			"c5409b3dcd23145ccfa5cb17593e0594b1c8b62f61489dadf57ea65a61a91070",
			"cc62b66ed29b0efc6120aca39698fa97531eff69f478149f66082bcd437687d7",
		},
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectRedshift} {
		t.Run(string(d), func(t *testing.T) {
			var inputs []string
			files, err := filepath.Glob("../../testdata/realworld/" + string(d) + "/*.sql")
			if err != nil || d == keywords.DialectPostgreSQL && len(files) == 0 {
				t.Fatalf("%s corpus: %v", d, err)
			}
			for _, file := range files {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				inputs = append(inputs, string(data))
			}
			inputs = append(inputs, routineSecuritySQL, `CREATE PROCEDURE p(INOUT a integer)
			AS $body$ DECLARE v integer; BEGIN SELECT a INTO v; RAISE INFO '%', v; END; $body$
			LANGUAGE plpgsql; SELECT 42;`)
			split, format, fp, scan, tr := sha256.New(), sha256.New(), sha256.New(), sha256.New(), sha256.New()
			scanner := security.NewScanner()
			for _, input := range inputs {
				statements := gosqlx.SplitStatements(input, string(d))
				fmt.Fprintf(split, "%q\n", statements)
				out, err := gosqlx.FormatWithDialect(input, gosqlx.FormatOptions{}, d)
				fmt.Fprintf(format, "%q %v\n", out, err)
				for _, sql := range statements {
					out, err := gosqlx.FormatWithDialect(sql, gosqlx.FormatOptions{}, d)
					fmt.Fprintf(format, "%q %v\n", out, err)
					for _, mode := range []fingerprint.Mode{fingerprint.ModeLegacy, fingerprint.ModeTokens, fingerprint.ModeFolded} {
						out, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: mode, Dialect: d})
						fmt.Fprintf(fp, "%q %v\n", out, err)
					}
					for _, to := range append(goldens.TranspileDialects(), keywords.DialectRedshift) {
						out, err := transpiler.Transpile(sql, d, to)
						fmt.Fprintf(tr, "%q %v\n", out, err)
					}
					tree, err := gosqlx.ParseWithDialect(sql, d)
					if err != nil {
						fmt.Fprintln(scan, err)
						continue
					}
					err = json.NewEncoder(scan).Encode(scanner.Scan(tree))
					ast.ReleaseAST(tree)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			for i, hash := range [][]byte{split.Sum(nil), format.Sum(nil), fp.Sum(nil), scan.Sum(nil), tr.Sum(nil)} {
				if got := fmt.Sprintf("%x", hash); got != want[d][i] {
					t.Errorf("%s changed: %s", []string{"split", "format", "fingerprint", "security", "transpile"}[i], got)
				}
			}
		})
	}
}
