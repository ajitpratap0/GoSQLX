package compare

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
	pgquery "github.com/pganalyze/pg_query_go/v6"
)

// TestTranspilePostgreSQLGrammar checks the emitted SQL with PostgreSQL's
// grammar. It does not resolve names, execute SQL or check equivalence.
func TestTranspilePostgreSQLGrammar(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := benchcorpus.Verify(root); err != nil {
		t.Fatal(err)
	}
	corpus, err := benchcorpus.Load(root)
	if err != nil {
		t.Fatal(err)
	}

	const target = keywords.DialectPostgreSQL
	for _, source := range []string{"clickhouse", "mariadb", "mysql", "oracle", "sqlite", "sqlserver"} {
		t.Run(source, func(t *testing.T) {
			rows := corpus.RealWorld(source)
			var refused, accepted, rejected, batches int
			for _, row := range rows {
				key := row.Key()
				out, err := gosqlx.Transpile(row.SQL, keywords.SQLDialect(source), target)
				if err != nil {
					var unsupported *transpiler.UnsupportedConstructError
					if !errors.As(err, &unsupported) || unsupported.Target != target || out != "" {
						t.Errorf("%s: unexpected transpiler error %T: %v, output %q", key, err, err, out)
						continue
					}
					refused++
					continue
				}

				// libpg_query receives a C string and would only parse the prefix.
				if strings.ContainsRune(out, 0) {
					t.Errorf("%s: NUL in output %q", key, out)
					continue
				}
				tree, err := pgquery.Parse(out)
				if err != nil {
					t.Errorf("%s: PostgreSQL rejected output (%T: %v), output %q", key, err, err, out)
					rejected++
					continue
				}
				if len(tree.GetStmts()) == 0 {
					t.Errorf("%s: no statements in output %q", key, out)
					continue
				}
				if len(tree.GetStmts()) > 1 {
					batches++
				}
				accepted++
			}
			t.Logf("inputs=%d refused=%d accepted=%d rejected=%d batches_within_accepted=%d", len(rows), refused, accepted, rejected, batches)
			if accepted == 0 {
				t.Error("no output passed the PostgreSQL grammar check")
			}
		})
	}
}
