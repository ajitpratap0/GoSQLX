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

// Any additional top-level statement is a stacked query, not only a verb list.
func TestStackedAnyAdditionalStatement(t *testing.T) {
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
	}
	for _, sql := range critical {
		if r := s.ScanSQL(sql); !hasPat(r.Findings, PatternStackedQuery, SeverityCritical) {
			t.Errorf("ScanSQL(%q): want CRITICAL STACKED_QUERY, got %+v", sql, r.Findings)
		}
	}
	medium := []string{
		"SELECT 1; SELECT * FROM users",
		"SELECT 1; CREATE TABLE z(a int)",
		"SELECT 1; DO $$ BEGIN PERFORM 1; END $$",
	}
	for _, sql := range medium {
		r := s.ScanSQL(sql)
		if !hasPat(r.Findings, PatternStackedQuery, SeverityMedium) || r.CriticalCount != 0 {
			t.Errorf("ScanSQL(%q): want MEDIUM STACKED_QUERY only, got %+v", sql, r.Findings)
		}
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			continue
		}
		if !hasPat(s.Scan(tree).Findings, PatternStackedQuery, SeverityMedium) {
			t.Errorf("Scan(%q): want STACKED_QUERY", sql)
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

// WHERE 1=1 on SELECT is the builder idiom (MEDIUM); on DELETE it stays CRITICAL.
func TestWholePredicateBySelectKind(t *testing.T) {
	s := NewScanner()
	r := s.ScanSQL("SELECT * FROM u WHERE 1=1 ORDER BY id")
	if r.CriticalCount != 0 || r.HighCount != 0 || !hasPat(r.Findings, PatternTautology, SeverityMedium) {
		t.Errorf("SELECT WHERE 1=1: want MEDIUM only, got %+v", r.Findings)
	}
	if r := s.ScanSQL("DELETE FROM u WHERE 1=1"); !hasPat(r.Findings, PatternTautology, SeverityCritical) {
		t.Errorf("DELETE WHERE 1=1: want CRITICAL, got %+v", r.Findings)
	}
	tree, err := gosqlx.Parse("SELECT * FROM u WHERE 1=1")
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Scan(tree); r.CriticalCount != 0 || !hasPat(r.Findings, PatternTautology, SeverityMedium) {
		t.Errorf("Scan SELECT WHERE 1=1: want MEDIUM only, got %+v", r.Findings)
	}
}

// AND binds tighter than OR: the constant belongs to the AND group.
func TestOrAndPrecedence(t *testing.T) {
	s := NewScanner()
	sql := "SELECT * FROM u WHERE a=1 OR 1=1 AND z=2"
	if r := s.ScanSQL(sql); hasPat(r.Findings, PatternTautology, SeverityLow) {
		t.Errorf("ScanSQL(%q): unexpected tautology %+v", sql, r.Findings)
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
