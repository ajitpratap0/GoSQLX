// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// The ref* functions are the T-SQL block rendering as it was before blocks
// were rendered in one pass: SQL() built from TSQLNested strings, and a
// layout that rendered every child again. renderTSQLBlock and the AST's
// SQL() must produce exactly their output.

func refStmtSQL(s ast.Statement) string {
	switch b := s.(type) {
	case *ast.BlockStatement:
		if b == nil {
			return ""
		}
		var buf bytes.Buffer
		buf.WriteString("BEGIN")
		refWriteBody(&buf, b.Body, &b.Unterminated)
		buf.WriteString(" END")
		return buf.String()
	case *ast.TryCatchStatement:
		if b == nil {
			return ""
		}
		var buf bytes.Buffer
		buf.WriteString("BEGIN TRY")
		refWriteBody(&buf, b.Try, &b.TryUnterminated)
		buf.WriteString(" END TRY BEGIN CATCH")
		refWriteBody(&buf, b.Catch, &b.CatchUnterminated)
		buf.WriteString(" END CATCH")
		return buf.String()
	case nil:
		return ""
	}
	if sq, ok := s.(interface{ SQL() string }); ok {
		return sq.SQL()
	}
	if tq, ok := s.(interface{ ToSQL() string }); ok {
		return tq.ToSQL()
	}
	return s.TokenLiteral()
}

func refTSQLNested(stmt ast.Statement) (text, term string) {
	text = strings.TrimRight(strings.TrimSpace(refStmtSQL(stmt)), "; \t\r\n")
	if text == "" {
		return "", ""
	}
	switch t := stmt.(type) {
	case *ast.LabelStatement:
		return text, ""
	case *ast.UtilityStatement:
		if t != nil && t.Kind == "LABEL" {
			return text, ""
		}
	}
	if i := strings.LastIndexByte(text, '\n'); strings.Contains(text[i+1:], "--") {
		return text, "\n;"
	}
	return text, ";"
}

func refWriteBody(buf *bytes.Buffer, body []ast.Statement, open *ast.StatementMarks) {
	for i, stmt := range body {
		buf.WriteByte(' ')
		text, term := refTSQLNested(stmt)
		if text == "" {
			buf.Truncate(buf.Len() - 1)
			continue
		}
		buf.WriteString(text)
		buf.WriteString(term)
		if open.Has(i) && buf.Len() > 0 && buf.Bytes()[buf.Len()-1] == ';' {
			buf.Truncate(buf.Len() - 1)
		}
	}
}

func refRenderTSQLBlock(s ast.Statement, opts ast.FormatOptions) string {
	compact := refStmtSQL(s)
	if !opts.NewlinePerClause {
		return compact
	}
	var sb strings.Builder
	refWriteLaidOut(&sb, s, opts, 0)
	if layout := sb.String(); slices.Equal(strings.Fields(layout), strings.Fields(compact)) {
		return layout
	}
	return compact
}

func refIsBlock(stmt ast.Statement) bool {
	switch b := stmt.(type) {
	case *ast.BlockStatement:
		return b != nil
	case *ast.TryCatchStatement:
		return b != nil
	}
	return false
}

// refIsLaidOut reports whether stmt is laid out over several lines: a
// block, an IF chain or a WHILE.
func refIsLaidOut(stmt ast.Statement) bool {
	switch c := stmt.(type) {
	case *ast.IfStatement:
		if c == nil {
			return false
		}
		for _, b := range c.Branches {
			if b != nil {
				return true
			}
		}
		return false
	case *ast.WhileStatement:
		return c != nil
	}
	return refIsBlock(stmt)
}

func refWriteLaidOut(sb *strings.Builder, s ast.Statement, opts ast.FormatOptions, depth int) {
	if refIsBlock(s) {
		refWriteBlock(sb, s, opts, depth)
		return
	}
	refWriteConditional(sb, s, opts, depth)
}

func refExprSQL(e ast.Expression) string {
	if sq, ok := e.(interface{ SQL() string }); ok && e != nil {
		return sq.SQL()
	}
	return ""
}

// refEndsInOpenIf reports whether an ELSE written after stmt would bind to
// an IF without ELSE that stmt ends in.
func refEndsInOpenIf(stmt ast.Statement) bool {
	switch t := stmt.(type) {
	case *ast.IfStatement:
		return t != nil && (t.Else == nil || refEndsInOpenIf(t.Else))
	case *ast.WhileStatement:
		return t != nil && refEndsInOpenIf(t.Body)
	}
	return false
}

// refWriteConditional lays an IF chain or WHILE out: each header at depth,
// a BEGIN ... END body at depth and any other body one deeper.
func refWriteConditional(sb *strings.Builder, s ast.Statement, opts ast.FormatOptions, depth int) {
	switch c := s.(type) {
	case *ast.IfStatement:
		first := true
		for i, branch := range c.Branches {
			if branch == nil {
				continue
			}
			followed := c.Else != nil
			for _, later := range c.Branches[i+1:] {
				followed = followed || later != nil
			}
			header := "IF " + refExprSQL(branch.Condition)
			if first {
				sb.WriteString(header)
			} else {
				refWriteLine(sb, opts, depth, "ELSE "+header)
			}
			first = false
			refWriteConditionalBody(sb, branch.Then, followed && refEndsInOpenIf(branch.Then), c.Unterminated.Has(i), opts, depth)
		}
		if c.Else != nil {
			refWriteLine(sb, opts, depth, "ELSE")
			refWriteConditionalBody(sb, c.Else, false, c.Unterminated.Has(len(c.Branches)), opts, depth)
		}
	case *ast.WhileStatement:
		sb.WriteString("WHILE " + refExprSQL(c.Condition))
		refWriteConditionalBody(sb, c.Body, false, c.BodyUnterminated, opts, depth)
	}
}

func refWriteConditionalBody(sb *strings.Builder, body ast.Statement, wrap, open bool, opts ast.FormatOptions, depth int) {
	if wrap {
		refWriteLine(sb, opts, depth, "BEGIN")
		refWriteNestedLine(sb, body, false, opts, depth+1)
		// Only a hand-built tree wraps (the parser binds ELSE to the
		// inner IF), so there are no marks to honor here.
		refWriteLine(sb, opts, depth, "END;")
		return
	}
	if refIsBlock(body) {
		refWriteNestedLine(sb, body, open, opts, depth)
		return
	}
	refWriteNestedLine(sb, body, open, opts, depth+1)
}

// refWriteNestedLine writes stmt on its own lines at depth, terminated
// unless open.
func refWriteNestedLine(sb *strings.Builder, stmt ast.Statement, open bool, opts ast.FormatOptions, depth int) {
	text, term := refTSQLNested(stmt)
	if text == "" {
		return
	}
	if open {
		term = ""
	}
	if refIsLaidOut(stmt) {
		refWriteLine(sb, opts, depth, "")
		refWriteLaidOut(sb, stmt, opts, depth)
	} else {
		refWriteLine(sb, opts, depth, text)
	}
	sb.WriteString(term)
}

func refWriteBlock(sb *strings.Builder, s ast.Statement, opts ast.FormatOptions, depth int) {
	switch b := s.(type) {
	case *ast.BlockStatement:
		sb.WriteString("BEGIN")
		refWriteBlockBody(sb, b.Body, &b.Unterminated, opts, depth+1)
		refWriteLine(sb, opts, depth, "END")
	case *ast.TryCatchStatement:
		sb.WriteString("BEGIN TRY")
		refWriteBlockBody(sb, b.Try, &b.TryUnterminated, opts, depth+1)
		refWriteLine(sb, opts, depth, "END TRY")
		refWriteLine(sb, opts, depth, "BEGIN CATCH")
		refWriteBlockBody(sb, b.Catch, &b.CatchUnterminated, opts, depth+1)
		refWriteLine(sb, opts, depth, "END CATCH")
	}
}

func refWriteBlockBody(sb *strings.Builder, body []ast.Statement, open *ast.StatementMarks, opts ast.FormatOptions, depth int) {
	for i, stmt := range body {
		isOpen := open.Has(i)
		text, term := refTSQLNested(stmt)
		if text == "" {
			continue
		}
		if refIsLaidOut(stmt) {
			refWriteLine(sb, opts, depth, "")
			refWriteLaidOut(sb, stmt, opts, depth)
		} else {
			refWriteLine(sb, opts, depth, text)
		}
		if !isOpen {
			sb.WriteString(term)
		}
	}
}

func refWriteLine(sb *strings.Builder, opts ast.FormatOptions, depth int, text string) {
	sb.WriteByte('\n')
	unit := " "
	if opts.IndentStyle == ast.IndentTabs {
		unit = "\t"
	}
	width := opts.IndentWidth
	if width <= 0 {
		width = 2
	}
	sb.WriteString(strings.Repeat(unit, width*depth))
	sb.WriteString(text)
}

// tsqlParityStyles are the option sets the parity tests render with.
func tsqlParityStyles() map[string]ast.FormatOptions {
	tabs := ast.ReadableStyle()
	tabs.IndentStyle = ast.IndentTabs
	wide := ast.ReadableStyle()
	wide.IndentWidth = 4
	zero := ast.ReadableStyle()
	zero.IndentWidth = 0
	return map[string]ast.FormatOptions{
		"compact": ast.CompactStyle(), "readable": ast.ReadableStyle(),
		"tabs": tabs, "wide": wide, "zero": zero,
	}
}

// refSQLMethod returns s.SQL(), "" for a nil interface.
func refSQLMethod(s ast.Statement) string {
	if sq, ok := s.(interface{ SQL() string }); ok {
		return sq.SQL()
	}
	return ""
}

// checkTSQLBlockParity checks block s against the reference rendering.
func checkTSQLBlockParity(t *testing.T, name string, s ast.Statement) {
	t.Helper()
	want := refStmtSQL(s)
	if got := refSQLMethod(s); got != want {
		t.Errorf("%s: SQL()\n got %q\nwant %q", name, got, want)
	}
	if text, term := ast.TSQLNested(s); text != strings.TrimRight(strings.TrimSpace(want), "; \t\r\n") {
		t.Errorf("%s: TSQLNested text %q, term %q", name, text, term)
	}
	for style, opts := range tsqlParityStyles() {
		if got, want := formatter.RenderTSQLBlock(s, opts), refRenderTSQLBlock(s, opts); got != want {
			t.Errorf("%s (%s):\n got %q\nwant %q", name, style, got, want)
		}
	}
}

// collectTSQLBlocks returns the typed blocks, IF chains and WHILEs in tree,
// nested ones included.
func collectTSQLBlocks(tree *ast.AST) []ast.Statement {
	var out []ast.Statement
	for _, st := range tree.Statements {
		ast.Inspect(st, func(n ast.Node) bool {
			switch b := n.(type) {
			case *ast.BlockStatement:
				out = append(out, b)
			case *ast.TryCatchStatement:
				out = append(out, b)
			case *ast.IfStatement:
				out = append(out, b)
			case *ast.WhileStatement:
				out = append(out, b)
			}
			return true
		})
	}
	return out
}

// tsqlParityLeaves are body statements for generated blocks: terminated
// and not, with comments, labels, strings holding "--", and control flow.
var tsqlParityLeaves = []string{
	"UPDATE dbo.Accounts SET Balance = Balance - 100 WHERE AccountId = 1",
	"select a, b from t where c = 'x--y'",
	"PRINT N'done' -- trailing note",
	"PRINT '--'",
	"SET NOCOUNT ON",
	"DECLARE @n INT = 1",
	"SET @n = @n + 1",
	"EXEC dbo.usp_Log @msg = N'x'",
	"BEGIN TRANSACTION",
	"COMMIT TRANSACTION",
	"ROLLBACK TRANSACTION",
	"THROW",
	"RAISERROR (N'bad', 16, 1)",
	"retry:",
	"GOTO retry",
	"IF @n > 1 PRINT 'big' ELSE PRINT 'small'",
	"WHILE @n < 3 SET @n = @n + 1",
	"INSERT INTO dbo.AuditLog (EventType) SELECT N'chg' FROM inserted",
	"RETURN",
	"WAITFOR DELAY '00:00:01'",
	"DELETE FROM dbo.Sessions WHERE LastSeen < @Cutoff /* old */",
}

// genTSQLBlock writes a random T-SQL block of at most depth levels.
func genTSQLBlock(r *detRandExt, sb *strings.Builder, depth int) {
	try := r.Intn(3) == 0
	body := func() {
		for n := r.Intn(5); n >= 0; n-- {
			sb.WriteString(" \n  ")
			if depth > 0 && r.Intn(4) == 0 {
				genTSQLBlock(r, sb, depth-1)
			} else {
				sb.WriteString(tsqlParityLeaves[r.Intn(len(tsqlParityLeaves))])
			}
			switch r.Intn(3) {
			case 0:
				sb.WriteByte(';')
			case 1:
				sb.WriteString(" ;")
			}
		}
		sb.WriteByte('\n')
	}
	if try {
		sb.WriteString("BEGIN TRY")
		body()
		sb.WriteString("END TRY\nBEGIN CATCH")
		body()
		sb.WriteString("END CATCH")
		return
	}
	sb.WriteString("BEGIN")
	body()
	sb.WriteString("END")
}

// tsqlParityInputs returns SQL Server scripts holding typed blocks: the
// benchmark corpus, its SQL Server files split into GO batches, and
// generated blocks.
func tsqlParityInputs(t *testing.T) []string {
	t.Helper()
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	var inputs []string
	for _, st := range append(set.All(), set.Excluded()...) {
		inputs = append(inputs, st.SQL)
	}
	root, err := benchcorpus.FindRoot()
	if err != nil {
		t.Fatalf("find root: %v", err)
	}
	corpusFS := os.DirFS(filepath.Join(root, "testdata", "realworld", "sqlserver"))
	files, _ := fs.Glob(corpusFS, "*.sql")
	for _, f := range files {
		b, err := fs.ReadFile(corpusFS, f)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, strings.Split(string(b), "\nGO\n")...)
	}
	r := newDetRandExt(1047)
	for range 3000 {
		var sb strings.Builder
		genTSQLBlock(r, &sb, 3)
		inputs = append(inputs, sb.String())
	}
	return inputs
}

// TestTSQLBlockRenderParityCorpus renders every typed block of the inputs,
// parsed as SQL Server, the old and the new way. Workers share the inputs,
// so the race run uses every core.
func TestTSQLBlockRenderParityCorpus(t *testing.T) {
	inputs := tsqlParityInputs(t)
	var next, blocks atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(inputs) {
					return
				}
				tree, err := parser.ParseWithDialect(inputs[i], keywords.DialectSQLServer)
				if err != nil {
					continue
				}
				for _, b := range collectTSQLBlocks(tree) {
					blocks.Add(1)
					checkTSQLBlockParity(t, fmt.Sprintf("input %d %.60q", i, inputs[i]), b)
				}
				ast.ReleaseAST(tree)
			}
		})
	}
	wg.Wait()
	if n := blocks.Load(); n < 2000 {
		t.Fatalf("only %d typed blocks in the inputs", n)
	}
	t.Logf("%d typed blocks", blocks.Load())
}

func utilityLeaf(text string) *ast.UtilityStatement {
	return &ast.UtilityStatement{Kind: "X", Text: text}
}

func openMarks(idx ...int) ast.StatementMarks {
	var m ast.StatementMarks
	for _, i := range idx {
		m.Mark(i)
	}
	return m
}

// TestTSQLBlockRenderParityEdges covers the shapes the corpus lacks: line
// comments that move the terminator to its own line, labels, empty and
// padded leaves, typed nil blocks, unterminated statements past the first
// 64, and a nested block whose text ends in a line comment.
func TestTSQLBlockRenderParityEdges(t *testing.T) {
	comment := utilityLeaf("PRINT 'a' -- note")
	commentNL := utilityLeaf("PRINT 'a'\n-- note")
	label := &ast.LabelStatement{Name: "retry"}
	labelUtil := &ast.UtilityStatement{Kind: "LABEL", Text: "again:"}
	nested := &ast.BlockStatement{Body: []ast.Statement{utilityLeaf("SELECT 1"), utilityLeaf("PRINT '--'")}}
	nestedComment := &ast.BlockStatement{Body: []ast.Statement{utilityLeaf("SELECT 1"), comment}, Unterminated: openMarks(1)}
	var nilBlock *ast.BlockStatement
	var nilTry *ast.TryCatchStatement
	long := make([]ast.Statement, 70)
	for i := range long {
		long[i] = utilityLeaf("SELECT " + strings.Repeat("x", i%5+1))
	}
	cases := map[string]ast.Statement{
		"comment":       &ast.BlockStatement{Body: []ast.Statement{comment, utilityLeaf("SELECT 2")}},
		"comment open":  &ast.BlockStatement{Body: []ast.Statement{comment, commentNL}, Unterminated: openMarks(0, 1)},
		"comment nl":    &ast.BlockStatement{Body: []ast.Statement{commentNL}},
		"labels":        &ast.BlockStatement{Body: []ast.Statement{label, utilityLeaf("SELECT 1"), labelUtil, utilityLeaf("GOTO retry")}},
		"padded":        &ast.BlockStatement{Body: []ast.Statement{utilityLeaf("  \t SELECT 1 ;; \r\n"), utilityLeaf("\u00a0PRINT 1\u00a0"), utilityLeaf("\u2028SELECT 2\u2028")}},
		"empty leaves":  &ast.BlockStatement{Body: []ast.Statement{utilityLeaf(""), utilityLeaf(" ; ;"), utilityLeaf("SELECT 1"), utilityLeaf("\n")}, Unterminated: openMarks(0, 3)},
		"empty body":    &ast.BlockStatement{},
		"nil children":  &ast.BlockStatement{Body: []ast.Statement{nilBlock, nilTry, nil, utilityLeaf("SELECT 1")}},
		"nested":        &ast.BlockStatement{Body: []ast.Statement{nested, utilityLeaf("SELECT 3")}, Unterminated: openMarks(1)},
		"nested open":   &ast.BlockStatement{Body: []ast.Statement{nested, nested}, Unterminated: openMarks(0)},
		"nested commnt": &ast.BlockStatement{Body: []ast.Statement{nestedComment, utilityLeaf("SELECT 4")}},
		"try": &ast.TryCatchStatement{
			Try:             []ast.Statement{nested, comment},
			Catch:           []ast.Statement{&ast.TryCatchStatement{Try: []ast.Statement{utilityLeaf("THROW")}}, utilityLeaf("ROLLBACK TRANSACTION")},
			TryUnterminated: openMarks(1), CatchUnterminated: openMarks(0, 1),
		},
		"long": &ast.BlockStatement{Body: long, Unterminated: openMarks(0, 63, 64, 65, 69)},
		"multiline leaf": &ast.BlockStatement{Body: []ast.Statement{
			utilityLeaf("SELECT a,\n       b\nFROM t"), utilityLeaf("PRINT N'é ünïcode'"),
		}},
		"set": &ast.BlockStatement{Body: []ast.Statement{
			&ast.SetStatement{Text: "SET NOCOUNT ON", Name: "NOCOUNT", Pos: models.Location{Line: 1, Column: 1}},
		}},
	}
	for name, s := range cases {
		checkTSQLBlockParity(t, name, s)
	}
	for _, s := range []ast.Statement{nilBlock, nilTry} {
		for style, opts := range tsqlParityStyles() {
			if got := formatter.RenderTSQLBlock(s, opts); got != "" {
				t.Errorf("typed nil (%s): got %q", style, got)
			}
		}
	}
}
