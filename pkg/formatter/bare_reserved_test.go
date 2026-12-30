package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A name written bare stays bare: a double-quoted "offset" is a string in
// MySQL, and a different, lower-case column in Oracle and Snowflake.
func TestFormatKeepsBareReservedColumnNames(t *testing.T) {
	cases := []struct {
		sql      string
		dialects []keywords.SQLDialect
	}{
		{"INSERT INTO k (id, offset) VALUES (1, 2)", []keywords.SQLDialect{"mysql", "mariadb", "oracle", "snowflake"}},
		{"UPDATE k SET offset = 1", []keywords.SQLDialect{"mysql", "mariadb", "oracle", "snowflake"}},
		{"UPDATE k SET k.end = 1", []keywords.SQLDialect{"mysql", "mariadb"}},
		{"INSERT INTO k (end, first, last) VALUES (1, 2, 3)", []keywords.SQLDialect{"mysql", "mariadb", "postgresql", "bigquery"}},
		{"INSERT INTO k (a) VALUES (1) ON DUPLICATE KEY UPDATE offset = 2", []keywords.SQLDialect{"mysql", "mariadb"}},
		{"CREATE TABLE t (a int, PRIMARY KEY (end))", []keywords.SQLDialect{"mysql", "postgresql"}},
		{"CREATE INDEX i ON t (first)", []keywords.SQLDialect{"mysql", "postgresql"}},
		{"MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET end = 1", []keywords.SQLDialect{"sqlserver"}},
	}
	for _, c := range cases {
		for _, d := range c.dialects {
			out, err := gosqlx.FormatWithDialect(c.sql, gosqlx.DefaultFormatOptions(), d)
			if err != nil {
				t.Errorf("%s: %s: %v", d, c.sql, err)
				continue
			}
			got := strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";")
			got = strings.NewReplacer("( ", "(", " )", ")").Replace(got)
			if got != c.sql {
				t.Errorf("%s: %s: got %s", d, c.sql, got)
			}
		}
	}
}
