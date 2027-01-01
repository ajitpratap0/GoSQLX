package security

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func hasPat(fs []Finding, p PatternType, min Severity) bool {
	rank := map[Severity]int{SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4}
	for _, f := range fs {
		if f.Pattern == p && rank[f.Severity] >= rank[min] {
			return true
		}
	}
	return false
}

// A stacked statement from the critical-verb set is reported; any other
// follow-on statement is an ordinary script and is not, as on origin/main.
func TestStackedCriticalVerbsOnly(t *testing.T) {
	s := NewScanner()
	critical := []string{
		"SELECT 1; GRANT ALL ON x TO y",
		"SELECT 1; REVOKE ALL ON x FROM y",
		"SELECT 1; REPLACE INTO a VALUES(1)",
		"SELECT 1; MERGE INTO a USING b ON a.id = b.id WHEN MATCHED THEN DELETE",
		"SELECT 1; CALL evil()",
		"SELECT 1; LOAD DATA INFILE '/etc/passwd' INTO TABLE t",
		"SELECT 1; SET ROLE admin",
		"SELECT 1; VACUUM INTO '/tmp/x'",
		"SELECT 1; WAITFOR DELAY '0:0:5'",
		"SELECT 1; WITH d AS (SELECT 1) DELETE FROM users",
		"SELECT 1; BEGIN DROP TABLE x",
		"SELECT * FROM u WHERE id=1; BEGIN DROP TABLE users; END",
		"BEGIN; UPDATE a SET b = 1; COMMIT;",
	}
	for _, sql := range critical {
		if r := s.ScanSQL(sql); !hasPat(r.Findings, PatternStackedQuery, SeverityCritical) {
			t.Errorf("ScanSQL(%q): want CRITICAL STACKED_QUERY, got %+v", sql, r.Findings)
		}
	}
	benign := []string{
		"SELECT 1; SELECT * FROM users",
		"SELECT 1; CREATE TABLE z(a int)",
		"SELECT 1; DO $$ BEGIN PERFORM 1; END $$",
		"SET search_path TO app; SELECT 1",
		"BEGIN; SELECT 1; COMMIT;",
		"CREATE TABLE a (x INT); CREATE INDEX i ON a (x);",
	}
	for _, sql := range benign {
		if r := s.ScanSQL(sql); hasPat(r.Findings, PatternStackedQuery, SeverityLow) {
			t.Errorf("ScanSQL(%q): want no STACKED_QUERY, got %+v", sql, r.Findings)
		}
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			continue
		}
		if r := s.Scan(tree); hasPat(r.Findings, PatternStackedQuery, SeverityLow) {
			t.Errorf("Scan(%q): want no STACKED_QUERY, got %+v", sql, r.Findings)
		}
	}
}

// A single statement, with or without a trailing semicolon, is not stacked.
func TestStackedSingleStatementClean(t *testing.T) {
	s := NewScanner()
	for _, sql := range []string{"SELECT 1;", "SELECT 1; -- done", "CREATE TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM b; END"} {
		if r := s.ScanSQL(sql); hasPat(r.Findings, PatternStackedQuery, SeverityLow) {
			t.Errorf("ScanSQL(%q): unexpected stacked finding %+v", sql, r.Findings)
		}
	}
}

// A numeric 1=1 that is the whole WHERE of a SELECT, or its leading AND
// conjunct, is the ORM builder idiom and not a finding. Every other tautology
// keeps its severity, and so does 1=1 in UPDATE or DELETE.
func TestWholePredicateBySelectKind(t *testing.T) {
	s := NewScanner()
	type want struct {
		sql string
		sev Severity // "" = no tautology finding
	}
	cases := []want{
		{"SELECT * FROM u WHERE 1=1", ""},
		{"SELECT * FROM u WHERE 1 = 1 ORDER BY id", ""},
		{"SELECT * FROM u WHERE (1=1)", ""},
		{"SELECT * FROM u WHERE 1=1 AND x=2", ""},
		{"SELECT * FROM u WHERE 1=1 AND x=2 AND y=3", ""},
		{"SELECT * FROM (SELECT * FROM u WHERE 1=1) s", ""},
		{"WITH c AS (SELECT 1 AS a) SELECT * FROM c WHERE 1=1", ""},
		{"SELECT * FROM u WHERE 2=2", SeverityMedium},
		{"SELECT * FROM u WHERE 'a'='a'", SeverityMedium},
		{"SELECT * FROM u WHERE '1'='1'", SeverityMedium},
		{"SELECT * FROM u WHERE id=id", SeverityMedium},
		{"SELECT * FROM u WHERE 1.0=1.0", SeverityMedium},
		{"SELECT a FROM u GROUP BY a HAVING 1=1", SeverityMedium},
		{"SELECT * FROM u WHERE x=2 OR 1=1", SeverityCritical},
		{"SELECT * FROM u WHERE 1=1 OR x=2", SeverityCritical},
		{"UPDATE u SET a=1 WHERE 1=1", SeverityCritical},
		{"DELETE FROM u WHERE 1=1", SeverityCritical},
		{"DELETE FROM u WHERE (1 = 1)", SeverityCritical},
	}
	for _, c := range cases {
		check := func(path string, fs []Finding) {
			var got Severity
			for _, f := range fs {
				if f.Pattern == PatternTautology {
					got = f.Severity
					break
				}
			}
			if got != c.sev {
				t.Errorf("%s(%q): tautology severity %q, want %q (%+v)", path, c.sql, got, c.sev, fs)
			}
		}
		check("ScanSQL", s.ScanSQL(c.sql).Findings)
		tree, err := gosqlx.Parse(c.sql)
		if err != nil {
			t.Fatalf("parse %q: %v", c.sql, err)
		}
		check("Scan", s.Scan(tree).Findings)
	}
}

// AND binds tighter than OR: the constant belongs to the AND group, so the
// condition as a whole is not always true (CRITICAL). The constant after the OR
// still bypasses a=1 and is MEDIUM.
func TestOrAndPrecedence(t *testing.T) {
	s := NewScanner()
	sql := "SELECT * FROM u WHERE a=1 OR 1=1 AND z=2"
	if r := s.ScanSQL(sql); hasPat(r.Findings, PatternTautology, SeverityHigh) || !hasPat(r.Findings, PatternTautology, SeverityMedium) {
		t.Errorf("ScanSQL(%q): want a MEDIUM tautology, got %+v", sql, r.Findings)
	}
	if r := s.ScanSQL("SELECT * FROM u WHERE a=1 AND z=2 OR 1=1"); !hasPat(r.Findings, PatternTautology, SeverityCritical) {
		t.Errorf("trailing OR 1=1 not flagged: %+v", r.Findings)
	}
}

// ScanSQL and Scan agree on the constants they fold.
func TestConstantFoldingAgreement(t *testing.T) {
	s := NewScanner()
	for _, cond := range []string{"NULL IS NULL", "-1 < 0", "(1)=(1)", "1+1=2", "2*3=6", "1 IS NOT NULL"} {
		sql := "SELECT * FROM u WHERE id=1 OR " + cond
		text := hasPat(s.ScanSQL(sql).Findings, PatternTautology, SeverityCritical)
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			t.Logf("skip %q: %v", sql, err)
			continue
		}
		ast := hasPat(s.Scan(tree).Findings, PatternTautology, SeverityCritical)
		if !text || !ast {
			t.Errorf("%q: text=%v ast=%v, want both", sql, text, ast)
		}
	}
}

func TestClosedBlockCommentAfterQuote(t *testing.T) {
	r := NewScanner().ScanSQL("SELECT * FROM u WHERE name = 'admin'/* AND pw='x'*/")
	if !hasPat(r.Findings, PatternComment, SeverityMedium) {
		t.Errorf("want COMMENT_BYPASS, got %+v", r.Findings)
	}
}
