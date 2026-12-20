// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFoldedBoundNames checks that an @name being declared or assigned
// keeps its spelling while an @name that is read folds. No bind parameter
// can stand where a name is declared or assigned. On SQL Server,
// DECLARE @a INT, @b INT; SELECT @a = 1, @b = 2; SELECT @a, @b returns 1, 2:
// SELECT @v = .. assigns there, while MySQL reads it as a comparison.
func TestFoldedBoundNames(t *testing.T) {
	ss := []keywords.SQLDialect{keywords.DialectSQLServer}
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = 1, @b = 2", "EXEC p @a = 1, @c = 2"},
		{"EXEC p @a = 1, @b = 2", "EXEC p @c = 1, @b = 2"},
		{"EXECUTE p @a = 1", "EXECUTE p @b = 1"},
		{"EXEC @rc = p", "EXEC @status = p"},
		{"DECLARE @a INT, @b INT", "DECLARE @a INT, @c INT"},
		{"DECLARE @a INT = 1, @b INT", "DECLARE @a INT = 1, @c INT"},
		{"SELECT @a = 1, @b = 2", "SELECT @a = 1, @c = 2"},
		{"SELECT @a = col FROM t", "SELECT @b = col FROM t"},
		{"SET @a = 1", "SET @b = 1"},
		{"SET @i += 1", "SET @j += 1"},
		{"UPDATE t SET @v = a, b = 1", "UPDATE t SET @w = a, b = 1"},
	}, false)
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = @x", "EXEC p @a = 1"},
		{"EXEC p @x, @y", "EXEC p @z, 1"},
		{"DECLARE @a INT = @x", "DECLARE @a INT = 1"},
		{"DECLARE @a INT = dbo.f(1, @x)", "DECLARE @a INT = dbo.f(1, 2)"},
		{"DECLARE c CURSOR FOR SELECT a, @x FROM t", "DECLARE c CURSOR FOR SELECT a, @y FROM t"},
		{"SET @a = @x", "SET @a = 1"},
		{"SELECT a FROM t WHERE @a = 1", "SELECT a FROM t WHERE @b = 1"},
		{"SELECT @a = 1 FROM t WHERE x = @p", "SELECT @a = 1 FROM t WHERE x = @q"},
		{"WHILE @i < 10 SET @i = @i + 1", "WHILE @j < 10 SET @i = @k + 1"},
		{"PRINT @msg", "PRINT @other"},
		{"RETURN @rc", "RETURN @status"},
		{"IF @i < 10 PRINT 1", "IF @j < 10 PRINT 1"},
	}, true)
	// A statement word ends an EXEC: in a batch without separators, the
	// @name compared in the next statement's WHERE is a value. On SQL Server,
	// DECLARE @a INT = 1; EXEC sp_executesql N'SELECT 1' SELECT 3 WHERE @a = 1
	// returns 3.
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = 1 SELECT x FROM t WHERE @b = 2", "EXEC p @a = 1 SELECT x FROM t WHERE @c = 2"},
		{"EXEC p @a = 1 IF @b = 2 PRINT 1", "EXEC p @a = 1 IF @c = 2 PRINT 1"},
	}, true)
	my := []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB}
	foldedPairs(t, my, [][2]string{
		{"SET @a = 1, @b = 2", "SET @a = 1, @c = 2"},
		{"SET @`a` = 1", "SET @`b` = 1"},
		{"SELECT @a := 1", "SELECT @b := 1"},
		// A quoted user variable that is assigned keeps its name too.
		{"SET @'a' = 1", "SET @'b' = 1"},
		{`SET @"a" = 1`, `SET @"b" = 1`},
		{"SET @a = 1, @'b' = 2", "SET @a = 1, @'c' = 2"},
		{"SELECT @'a' := 1", "SELECT @'b' := 1"},
		{"SET @`my var` = 1", "SET @`my  var` = 1"},
		{"SET @`a` = 1", "SET @`a``` = 1"},
	}, false)
	foldedPairs(t, my, [][2]string{
		{"SELECT @a = 1, @b = 2", "SELECT @c = 1, @d = 2"},
		{"SELECT @`b`", "SELECT @c"},
		{"SELECT @`b`", "SELECT @'x'"},
		{`SELECT @"b"`, "SELECT @c"},
		{"SET @a = @`b`", "SET @a = 1"},
		// MySQL 8.4: SET @x = 5; SELECT @`x`, @x, @`x` = @x returns 5, 5, 1,
		// and after SET @`x` = 7, @x, @'x' and @"x" all return 7: one
		// variable, so every spelling of an assigned name matches.
		{"SET @'a' = 1", "SET @a = 1"},
		{"SET @`a` = 1", "SET @a = 1"},
		{`SET @"a" = 1`, "SET @a = 1"},
		{"SET @`my var` = 1", "SET @'my var' = 1"},
		{"SELECT @`a` := 1, @'b' := 2", "SELECT @a := 1, @b := 2"},
	}, true)
}

// TestFoldedReadVariables pins the documented folding of variables that
// are read: SQL cannot tell a bind parameter from a local variable, so a
// declared variable used as a value and a table variable fold.
func TestFoldedReadVariables(t *testing.T) {
	for _, c := range []struct{ sql, want string }{
		{"DECLARE @x INT = 1; SELECT a FROM t WHERE b = @x", "DECLARE @x INT = ?; SELECT a FROM t WHERE b = ?"},
		{"SELECT * FROM @t WHERE a = @x", "SELECT * FROM ? WHERE a = ?"},
		{"DECLARE @t TABLE (a INT); INSERT INTO @t VALUES (@x)", "DECLARE @t TABLE (a INT); INSERT INTO ? VALUES (?)"},
	} {
		if got := folded(t, c.sql, keywords.DialectSQLServer); got != c.want {
			t.Errorf("folded(%q) = %q, want %q", c.sql, got, c.want)
		}
	}
}

// TestFoldedBoundNameLists checks every element of each list in which @names
// are declared or assigned: the first element and later ones keep their
// spelling alike, and a value in any element folds.
func TestFoldedBoundNameLists(t *testing.T) {
	type list struct {
		d          keywords.SQLDialect
		head, tail string
		// elem renders element i binding name n to value v.
		elem func(n, v string) string
	}
	lists := []list{
		{keywords.DialectSQLServer, "DECLARE ", "", func(n, v string) string { return n + " INT = " + v }},
		{keywords.DialectSQLServer, "DECLARE ", "", func(n, _ string) string { return n + " INT" }},
		{keywords.DialectSQLServer, "EXEC dbo.p ", "", func(n, v string) string { return n + " = " + v }},
		// An OUTPUT argument keeps its variable: TestFoldedExecOutputArguments.
		{keywords.DialectSQLServer, "EXECUTE p ", " WITH RECOMPILE", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectSQLServer, "SELECT ", " FROM t", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectSQLServer, "UPDATE t SET ", " WHERE id = 1", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectMySQL, "SET ", "", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectMySQL, "SET ", "", func(n, v string) string { return n + " := " + v }},
		{keywords.DialectMySQL, "SELECT ", " FROM t", func(n, v string) string { return n + " := " + v }},
		{keywords.DialectMariaDB, "SET ", "", func(n, v string) string { return n + " = " + v }},
	}
	render := func(l list, names, values []string) string {
		parts := make([]string, len(names))
		for i := range names {
			parts[i] = l.elem(names[i], values[i])
		}
		return l.head + strings.Join(parts, ", ") + l.tail
	}
	base := []string{"@a", "@b", "@c"}
	for _, l := range lists {
		values := []string{"1", "2", "3"}
		want := folded(t, render(l, base, values), l.d)
		for i := range base {
			// Renaming element i changes the fingerprint.
			names := append([]string(nil), base...)
			names[i] = "@z"
			if got := folded(t, render(l, names, values), l.d); got == want {
				t.Errorf("%q: renaming element %d of %q kept the fingerprint %q", l.d, i, render(l, base, values), got)
			}
			// A variable read as element i's value folds like a literal.
			vs := append([]string(nil), values...)
			vs[i] = "@v"
			if got := folded(t, render(l, base, vs), l.d); got != want {
				t.Errorf("%q: %q = %q, want %q (value of element %d folds)", l.d, render(l, base, vs), got, want, i)
			}
		}
	}
}

// TestFoldedAssignedUserVariableReadsBack checks that an assigned MySQL
// user variable written as @a or @`a b` is spaced as the tokenizer reads
// that text back: one variable token, not a name, so a '(' after it keeps
// its space. Fuzz regression testdata/fuzz/FuzzNormalizeFolded/26377f4ea671f67a.
func TestFoldedAssignedUserVariableReadsBack(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		for _, c := range []struct{ sql, want string }{
			{"SET@'A'(=", "SET @A (="},
			{"SET @A(=", "SET @A (="},
			{"SET @'a b' = (1)", "SET @`a b` = (?)"},
			{"SET @a = 1, @'a b'(=", "SET @a = ?, @`a b` (="},
		} {
			got := folded(t, c.sql, d)
			if got != c.want {
				t.Errorf("%s: folded(%q) = %q, want %q", d, c.sql, got, c.want)
			}
			if again := folded(t, got, d); again != got {
				t.Errorf("%s: folded(%q) = %q is not a fixed point: %q", d, c.sql, got, again)
			}
		}
	}
}

// TestFoldedExecOutputArguments checks that an EXEC argument marked OUTPUT
// or OUT, positional or named, keeps its name: the procedure writes to it,
// so it is an assignment target like the target of SET, not a value.
func TestFoldedExecOutputArguments(t *testing.T) {
	ss := []keywords.SQLDialect{keywords.DialectSQLServer, ""}
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a OUTPUT", "EXEC p @b OUTPUT"},
		{"EXEC p @a OUT", "EXEC p @b OUT"},
		{"EXEC p @a output", "EXEC p @b output"},
		{"EXEC p 1, @a OUTPUT", "EXEC p 1, @b OUTPUT"},
		{"EXEC p @x = @a OUTPUT", "EXEC p @x = @b OUTPUT"},
		{"EXECUTE p @x = 1, @y = @a OUT", "EXECUTE p @x = 1, @y = @b OUT"},
	}, false)
	foldedPairs(t, ss, [][2]string{
		// Input arguments still fold.
		{"EXEC p @a, @r OUTPUT", "EXEC p @b, @r OUTPUT"},
		{"EXEC p @x = @a, @y = @r OUT", "EXEC p @x = 1, @y = @r OUT"},
		// Outside EXEC, OUTPUT after a variable is no argument mode.
		{"SELECT @a output FROM t", "SELECT @b output FROM t"},
	}, true)
	for _, d := range ss {
		if got, want := folded(t, "EXEC p @x = @a OUTPUT, @b", d), "EXEC p @x = @a OUTPUT, ?"; got != want {
			t.Errorf("%q: folded = %q, want %q", d, got, want)
		}
	}
}
