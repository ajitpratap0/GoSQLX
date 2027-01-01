package gosqlx_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// A routine without BEGIN ... END ends at its first semicolon, whatever word
// its one statement starts with and whatever CASE or IF it holds.
func TestSplitMySQLSingleStatementRoutines(t *testing.T) {
	for _, first := range []string{
		"CREATE PROCEDURE p() SET @a = CASE WHEN 1 THEN 2 END",
		"CREATE PROCEDURE p() COMMENT 'c' SET @a = IF(1, 2, 3)",
		"CREATE PROCEDURE p() START TRANSACTION",
		"CREATE PROCEDURE p() LOCK TABLES t READ",
		"CREATE PROCEDURE p() GET DIAGNOSTICS @n = ROW_COUNT",
		"CREATE FUNCTION f() RETURNS INT DETERMINISTIC RETURN CASE WHEN 1 THEN 2 END",
		"CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.a = CASE WHEN 1 THEN 2 END",
		"CREATE DEFINER=`u`@`h` VIEW v AS SELECT CASE WHEN 1 THEN 2 END AS `function`",
	} {
		for _, d := range []string{"mysql", "mariadb"} {
			got := gosqlx.SplitStatements(first+"; SELECT 1;", d)
			if want := []string{first, " SELECT 1"}; !reflect.DeepEqual(got, want) {
				t.Errorf("%s: got %q, want %q", d, got, want)
			}
		}
	}
}
