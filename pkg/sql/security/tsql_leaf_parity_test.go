// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// leafParity is what typing a SQL Server leaf statement must not change.
type leafParity struct {
	Err          string
	Starts, Ends []models.Location
	Kinds        []string
	Findings     []security.Finding
}

// leafParityOf parses sql and returns its leafParity and the number of typed
// leaves (DECLARE, SET @x, PRINT, RETURN, THROW, RAISERROR, WAITFOR, EXEC, BREAK, CONTINUE) and routines.
func leafParityOf(t *testing.T, sql string, opts ...parser.ParserOption) (leafParity, int) {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return leafParity{Err: err.Error()}, 0
	}
	p := parser.NewParser(append(opts, parser.WithDialect(string(keywords.DialectSQLServer)))...)
	defer p.Release()
	tree, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		return leafParity{Err: err.Error()}, 0
	}
	defer ast.ReleaseAST(tree)
	r := leafParity{
		Starts: append([]models.Location(nil), tree.StatementStarts...),
		Ends:   append([]models.Location(nil), tree.StatementEnds...),
	}
	typed := 0
	var visit func(ast.Node)
	visit = func(n ast.Node) {
		if s, ok := n.(ast.Statement); ok {
			r.Kinds = append(r.Kinds, ast.StatementKind(s))
			switch s.(type) {
			case *ast.DeclareStatement, *ast.SetVariableStatement, *ast.PrintStatement, *ast.ReturnStatement,
				*ast.ThrowStatement, *ast.RaiserrorStatement, *ast.WaitForStatement, *ast.ExecStatement,
				*ast.BreakStatement, *ast.ContinueStatement, *ast.CreateRoutineStatement:
				typed++
				return // a verbatim leaf has no children
			}
		}
		for _, c := range n.Children() {
			visit(c)
		}
	}
	for _, s := range tree.Statements {
		visit(s)
	}
	r.Findings = append(r.Findings, security.NewScanner().Scan(tree).Findings...)
	return r, typed
}

// TestTSQLTypedLeavesMatchVerbatim compares every input with the parse that
// legacy fingerprints use, which keeps these statements verbatim: the same
// SQL is accepted, with the same boundaries, kinds and security findings.
func TestTSQLTypedLeavesMatchVerbatim(t *testing.T) {
	inputs := []string{
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS BEGIN print 1+1; END",
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS IF 1 = 1 print 1+1",
		"EXECUTE AS LOGIN = 'app' WITH NO REVERT",
		"CREATE PROC p @s varchar(9) AS BEGIN EXEC('DROP TABLE t; ' + @s); EXEC xp_cmdshell 'dir'; END",
		"CREATE FUNCTION f() RETURNS TABLE AS RETURN SELECT a FROM t WHERE 1=1",
	}
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range set.RealWorld(string(keywords.DialectSQLServer)) {
		inputs = append(inputs, st.SQL)
	}
	corpus := len(inputs)
	for _, leaf := range []string{
		"DECLARE @X int = 1", "DECLARE @X AS [int]", "DECLARE @T TABLE (id int PRIMARY KEY)", "DECLARE @c CURSOR",
		"DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT x FROM t",
		"SET @X = 1", "SET @X += 2", "SET @X ^= 2", "SET @c = CURSOR LOCAL FOR SELECT x FROM t", "SET NOCOUNT ON",
		"PRINT N'hello'", "RETURN", "RETURN @X+1", "THROW", "THROW 50000, N'bad', 1",
		"RAISERROR(N'bad %s',16,1,N'arg') WITH NOWAIT, LOG", "WAITFOR DELAY '00:00:01'", "WAITFOR TIME @t",
		"EXEC dbo.p", "EXEC [a.b].c", "EXEC s.[a.b] 1", "EXECUTE @m @x=1, @y=@v OUTPUT", "EXEC @r = dbo.p DEFAULT, @x OUTPUT",
		"EXEC (N'SELECT '+ @x) AT [remote]", "EXECUTE ('SELECT ?', @x) AS USER = 'u'", "EXEC p WITH RECOMPILE",
		// Incomplete or unsupported forms: the error or the fallback is the same.
		"DECLARE", "SET @x =", "PRINT (1,2)+", "RETURN (", "THROW 1,2", "RAISERROR(1)", "WAITFOR RECEIVE", "EXEC", "EXECUTE (", "BREAK 1",
		"BREAK", "CONTINUE",
		// Findings come from the source text, never from the children as well.
		"PRINT 'xp_cmdshell'", "EXEC xp_cmdshell 'dir'", "PRINT ' OR 1=1 --'", "RETURN (SELECT x FROM t WHERE 1=1)",
		"EXEC('DROP TABLE t; ' + @x)", "SET @s = 'a' + @x + ' OR 1=1'", "DECLARE @s varchar(9) = (SELECT 1 WHERE 1=1)",
	} {
		for _, wrapper := range []string{
			"%s", "BEGIN %s; END", "BEGIN TRY %s; END TRY BEGIN CATCH PRINT 0; END CATCH",
			"IF @x=1 %s ELSE PRINT 0", "WHILE @x=1 %s",
		} {
			sql := fmt.Sprintf(wrapper, leaf)
			inputs = append(inputs, sql, sql+"; SELECT 2", sql+"\nSELECT 2", strings.ReplaceAll(sql, " ", "\n"))
		}
	}
	typedCorpus, typedForms := 0, 0
	for i, sql := range inputs {
		got, typed := leafParityOf(t, sql)
		want, verbatim := leafParityOf(t, sql, parser.WithLegacyExpressionShapes(), parser.WithStableNameMarks())
		if verbatim != 0 {
			t.Fatalf("%q: the verbatim parse typed %d leaves; the comparison is vacuous", sql, verbatim)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q\n typed    %+v\n verbatim %+v", sql, got, want)
		}
		if i < corpus {
			typedCorpus += typed
		} else {
			typedForms += typed
		}
	}
	if typedCorpus == 0 || typedForms == 0 {
		t.Errorf("typed %d corpus and %d generated leaves; the comparison is vacuous", typedCorpus, typedForms)
	}
}
