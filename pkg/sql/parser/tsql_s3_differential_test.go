// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Only regenerate with the production files overlaid from untouched 81454df6 (origin/main at the v1.19.0 merge).
// The ordinary test compares against that independent legacy-parser oracle.
// edge/26 and edge/27 (BEGIN; opens a block) differ from it on purpose and were edited in.
// edge/18 names the end of the input as the position of its error.
var updateTSQLS3Parity = flag.Bool("update-tsql-s3-parity", false, "record untouched origin/main T-SQL conditional parity")

type tsqlS3Input struct{ name, sql string }
type tsqlS3Statement struct {
	Kind     string            `json:"kind"`
	Text     string            `json:"text,omitempty"`
	Children []tsqlS3Statement `json:"children,omitempty"`
}
type tsqlS3Record struct {
	Name       string            `json:"name"`
	Error      string            `json:"error,omitempty"`
	Count      int               `json:"count"`
	Starts     []models.Location `json:"starts,omitempty"`
	Ends       []models.Location `json:"ends,omitempty"`
	Statements []tsqlS3Statement `json:"statements,omitempty"`
	Checks     int               `json:"checks,omitempty"`
}
type tsqlS3Golden struct {
	Base             string         `json:"base"`
	Records          []tsqlS3Record `json:"records"`
	StableRoundtrips []string       `json:"stable_roundtrips"`
}

func tsqlS3Inputs(t *testing.T) []tsqlS3Input {
	t.Helper()
	var cases []tsqlS3Input
	add := func(name, sql string) { cases = append(cases, tsqlS3Input{name, sql}) }
	for i, sql := range []string{
		"IF @x = 1 SELECT 1 ELSE SELECT 2; SELECT 3",
		"IF @x = 1 IF @y = 2 PRINT 1; ELSE PRINT 2; ELSE PRINT 3",
		"IF @x = 1 WHILE @y < 2 IF @z = 3 SELECT 1 ELSE SELECT 2 ELSE SELECT 3",
		"WHILE @x < 3 BEGIN IF @y = 2 BREAK ELSE CONTINUE; SELECT 4; END; SELECT 5",
		"BEGIN TRY IF @x = 1 BEGIN SELECT 1 END ELSE SELECT 2 END TRY BEGIN CATCH WHILE @x = 1 PRINT 3 END CATCH",
		"IF EXISTS (SELECT 1 FROM t WHERE t.x = @x) DROP TABLE t CREATE TABLE t (a INT)",
		"IF @x = 1 SELECT FROM; ELSE SELECT 2",
		"BEGIN IF @x = 1 SELECT FROM; ELSE PRINT 2; SELECT 3 END",
		"IF @x = 1 BEGIN SELECT CASE WHEN 1 = 1 THEN 2 3 END END",
		"IF @x = 1 BEGIN TRY SELECT 1 END TRY",
		"IF @x = 1 BEGIN SELECT 1", "WHILE @x = 1 BEGIN TRY SELECT 1",
		"IF @x = 1", "WHILE @x = 1;", "IF @x = 1 ELSE PRINT 2",
		"IF @x = 1 PRINT 1 ELSE", "IF @x = 1 PRINT 1 ELSE ELSE PRINT 2",
		"IF @x = 1 PRINT 1 ELSE END", "IF (@x = 1 PRINT 1",
		"IF @x = 1 SELECT 1\nGO\nSELECT 2", "IF @x = 1 BEGIN SELECT 1\nGO\nEND",
		"IF @x = 1 BEGIN SELECT 1\nGO END", "WHILE @x = 1 BEGIN\nGO 5 END",
		"BEGIN IF @x = 1 PRINT 'ELSE END GO'; ELSE PRINT 'BEGIN'; END",
		"IF @x = 1 -- IF ignored\n BEGIN /* ELSE */ SELECT 1 END ELSE SELECT 2",
		"IF t.[END] = 1 SELECT t.[BEGIN] FROM t ELSE SELECT 2",
		"IF 1=1 BEGIN; SELECT 1; END", "WHILE 1=1 BEGIN BEGIN; SELECT 1; END END",
		"IF @x = 1 BEGIN TRY SELECT 1 END TRY BEGIN CATCH END CATCH ELSE PRINT 2",
	} {
		add(fmt.Sprintf("edge/%02d", i), sql)
	}
	for _, depth := range []int{99, 100, 101, 150, 1000} {
		for _, kind := range []string{"IF", "WHILE"} {
			prefix := kind + " @x = 1 "
			block := strings.Repeat("BEGIN ", depth) + "SELECT 1 " + strings.Repeat("END ", depth)
			add(fmt.Sprintf("depth/%s/block/%d", kind, depth), prefix+block)
			add(fmt.Sprintf("depth/%s/condition/%d", kind, depth), kind+" "+strings.Repeat("(", depth)+"@x = 1"+strings.Repeat(")", depth)+" SELECT 1")
			add(fmt.Sprintf("depth/%s/nesting/%d", kind, depth), strings.Repeat(prefix, depth)+"SELECT 1")
			add(fmt.Sprintf("depth/%s/missing-end/%d", kind, depth), prefix+strings.TrimSuffix(block, "END "))
		}
	}
	// These exact generated mutations were captured with the legacy parser
	// oracle. Keep their inputs stable when changing the test harness.
	data, err := os.ReadFile("testdata/tsql_s3_generated.json")
	if err != nil {
		t.Fatal(err)
	}
	var generated []string
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	if len(generated) != 180 {
		t.Fatalf("generated mutation count = %d, want 180", len(generated))
	}
	for i, sql := range generated {
		add(fmt.Sprintf("generated/%03d", i), sql)
	}
	for _, path := range tsqlBoundaryFiles(t) {
		sql, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		add("corpus/"+path, string(sql))
	}
	return cases
}

// Conditional internals deliberately collapse to the old opaque node boundary:
// S3 may expose children, but its legacy Kind and verbatim Text must agree.
func tsqlS3Statements(node ast.Node) []tsqlS3Statement {
	var result []tsqlS3Statement
	var visit func(ast.Node)
	visit = func(n ast.Node) {
		if stmt, ok := n.(ast.Statement); ok {
			kind := fmt.Sprintf("%T", stmt)
			conditional := false
			switch v := stmt.(type) {
			case *ast.UtilityStatement:
				kind = v.Kind
				conditional = kind == "IF" || kind == "WHILE"
			case *ast.SetVariableStatement:
				result = append(result, tsqlS3Statement{Kind: "*ast.SetStatement"})
				return
			case *ast.DeclareStatement, *ast.PrintStatement, *ast.ReturnStatement, *ast.ThrowStatement, *ast.RaiserrorStatement, *ast.WaitForStatement, *ast.ExecStatement,
				*ast.BreakStatement, *ast.ContinueStatement, *ast.CreateRoutineStatement:
				result = append(result, tsqlS3Statement{Kind: ast.StatementKind(stmt)})
				return
			case *ast.IfStatement:
				kind, conditional = "IF", true
			case *ast.WhileStatement:
				kind, conditional = "WHILE", true
			}
			item := tsqlS3Statement{Kind: kind}
			if conditional {
				// Reflection keeps this test buildable against the untouched base, whose
				// predeclared IfStatement/WhileStatement types do not yet have Text.
				value := reflect.ValueOf(stmt).Elem().FieldByName("Text")
				if value.IsValid() && value.Kind() == reflect.String {
					item.Text = value.String()
				}
			} else {
				for _, child := range n.Children() {
					item.Children = append(item.Children, tsqlS3Statements(child)...)
				}
			}
			result = append(result, item)
			return
		}
		for _, child := range n.Children() {
			visit(child)
		}
	}
	visit(node)
	return result
}

func tsqlS3Result(name string, tree *ast.AST, err error) tsqlS3Record {
	record := tsqlS3Record{Name: name}
	if err != nil {
		record.Error = err.Error()
	}
	if tree != nil {
		record.Count = len(tree.Statements)
		record.Starts = append(record.Starts, tree.StatementStarts...)
		record.Ends = append(record.Ends, tree.StatementEnds...)
		record.Statements = tsqlS3Statements(tree)
	}
	return record
}

type tsqlS3CancelAfter struct {
	cancelAfter
	checks int
}

func (c *tsqlS3CancelAfter) Err() error { c.checks++; return c.cancelAfter.Err() }

func tsqlS3Snapshot(t *testing.T) tsqlS3Golden {
	t.Helper()
	snapshot := tsqlS3Golden{Base: "81454df6ccefc7c0db069721279910a63baf2aa6"}
	for _, input := range tsqlS3Inputs(t) {
		tree, err := ParseWithDialect(input.sql, keywords.DialectSQLServer)
		snapshot.Records = append(snapshot.Records, tsqlS3Result(input.name, tree, err))
		if err == nil && tree != nil {
			canonical := tree.SQL()
			round, roundErr := ParseWithDialect(canonical, keywords.DialectSQLServer)
			stable := roundErr == nil && round.SQL() == canonical && s2StatementShape(round) == s2StatementShape(tree)
			if stable {
				snapshot.StableRoundtrips = append(snapshot.StableRoundtrips, input.name)
			} else if !*updateTSQLS3Parity && tsqlS3HasTypedConditional(tree) {
				t.Errorf("%s: typed conditional SQL or recursive statement shape is not a roundtrip fixpoint", input.name)
			}
			ast.ReleaseAST(round)
		}
		ast.ReleaseAST(tree)
	}
	// The countdown context measures all Err calls, including successful parses.
	// Baseline capture and branch comparison use the identical token entry point.
	for i, sql := range []string{
		"IF @x = 1 SELECT @x ELSE SELECT 2; SELECT 3",
		"WHILE @x = 1 BEGIN SELECT 1; IF @y = 2 SELECT 2 ELSE SELECT 3 END",
		"BEGIN TRY IF EXISTS (SELECT 1) SELECT 1 END TRY BEGIN CATCH WHILE @x = 1 SELECT 2 END CATCH",
		"IF (@x + 1) > 0 BEGIN SELECT FROM; SELECT 2 END ELSE PRINT 3",
		"IF @x = 1 " + strings.Repeat("BEGIN ", 101) + "SELECT 1 " + strings.Repeat("END ", 101),
		"IF " + strings.Repeat("(", 150) + "@x = 1" + strings.Repeat(")", 150) + " SELECT 1",
		"IF @x = 1 BEGIN SELECT 1", "IF @x = 1 PRINT 1 ELSE",
	} {
		tkz := tokenizer.GetTokenizer()
		tokens, err := tkz.Tokenize([]byte(sql))
		tokenizer.PutTokenizer(tkz)
		if err != nil {
			t.Fatal(err)
		}
		for _, budget := range []int{0, 1, 2, 3, 5, 10, 25, 100, 1000, 1000000} {
			ctx := &tsqlS3CancelAfter{cancelAfter: cancelAfter{Context: context.Background(), left: budget}}
			p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
			tree, err := p.ParseContextFromModelTokens(ctx, tokens)
			record := tsqlS3Result(fmt.Sprintf("cancellation/%02d/%d", i, budget), tree, err)
			record.Checks = ctx.checks
			snapshot.Records = append(snapshot.Records, record)
			ast.ReleaseAST(tree)
			p.Release()
		}
	}
	return snapshot
}

func TestTSQLS3DifferentialParity(t *testing.T) {
	got := tsqlS3Snapshot(t)
	const path = "testdata/tsql_s3_parity.golden"
	if *updateTSQLS3Parity {
		data, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want tsqlS3Golden
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if got.Base != want.Base || len(got.Records) != len(want.Records) {
		t.Fatalf("baseline identity/count changed: %s %d / %s %d", got.Base, len(got.Records), want.Base, len(want.Records))
	}
	for i, record := range want.Records {
		t.Run(record.Name, func(t *testing.T) {
			if strings.HasPrefix(record.Name, "cancellation/") {
				checkTSQLS3Cancellation(t, got.Records[i], record)
				return
			}
			if !reflect.DeepEqual(got.Records[i], record) {
				expected, _ := json.Marshal(record)
				actual, _ := json.Marshal(got.Records[i])
				t.Errorf("untouched base parity differs\nwant: %s\ngot:  %s", expected, actual)
			}
		})
	}
	// Record baseline stability separately: rendering intentionally changes for
	// typed conditionals, while each accepted SQL/statement-shape fixpoint must hold.
	stable := make(map[string]bool, len(got.StableRoundtrips))
	for _, name := range got.StableRoundtrips {
		stable[name] = true
	}
	for _, name := range want.StableRoundtrips {
		if !stable[name] {
			t.Errorf("%s: SQL or recursive typed statement shape lost its roundtrip fixpoint", name)
		}
	}
}

// checkTSQLS3Cancellation compares a parse under a context that is cancelled
// after a number of checks (the last part of the record's name) with the
// baseline. The baseline neither parsed conditions, so it made fewer checks,
// nor returned the error when a check inside a body reported it: it kept the
// statement verbatim. Now a parse that observed the cancellation returns it;
// one that did not matches the baseline's uncancelled result.
func checkTSQLS3Cancellation(t *testing.T, got, want tsqlS3Record) {
	t.Helper()
	budget, err := strconv.Atoi(got.Name[strings.LastIndexByte(got.Name, '/')+1:])
	if err != nil {
		t.Fatal(err)
	}
	canceled := context.Canceled.Error()
	if got.Checks > budget {
		if got.Error != canceled || got.Count != 0 {
			t.Errorf("cancelled at check %d of %d: error %q, %d statements", budget+1, got.Checks, got.Error, got.Count)
		}
		return
	}
	if want.Error == canceled {
		t.Errorf("the baseline observed the cancellation, this parse did not (%d checks)", got.Checks)
	}
	got.Checks, want.Checks = 0, 0
	if !reflect.DeepEqual(got, want) {
		t.Errorf("uncancelled parse differs from the baseline\nwant: %+v\ngot:  %+v", want, got)
	}
}

func FuzzTSQLS3Roundtrip(f *testing.F) {
	for _, sql := range []string{
		"IF @x=1 SELECT 1 ELSE SELECT 2", "WHILE @x<2 BEGIN IF @y=3 PRINT 1 ELSE PRINT 2 END",
		"BEGIN TRY IF @x=1 SELECT 1 END TRY BEGIN CATCH WHILE @x=2 PRINT 3 END CATCH",
		"IF EXISTS (SELECT 1) BEGIN SELECT 1 END ELSE SELECT 2",
	} {
		f.Add(sql)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		if len(sql) > 8192 {
			return
		}
		first, err := ParseWithDialect(sql, keywords.DialectSQLServer)
		defer ast.ReleaseAST(first)
		if err != nil || first == nil {
			return
		}
		if !tsqlS3HasTypedConditional(first) {
			return
		}
		canonical := first.SQL()
		second, err := ParseWithDialect(canonical, keywords.DialectSQLServer)
		defer ast.ReleaseAST(second)
		if err != nil {
			t.Fatalf("rendered typed SQL no longer parses: %v\n%s", err, canonical)
		}
		if second.SQL() != canonical || s2StatementShape(second) != s2StatementShape(first) {
			t.Fatalf("typed conditional SQL/statement shape is not a fixpoint\n%s\n%s\n%s\n%s", canonical, second.SQL(), s2StatementShape(first), s2StatementShape(second))
		}
	})
}

func tsqlS3HasTypedConditional(node ast.Node) bool {
	switch node.(type) {
	case *ast.IfStatement, *ast.WhileStatement:
		return true
	}
	for _, child := range node.Children() {
		if tsqlS3HasTypedConditional(child) {
			return true
		}
	}
	return false
}

// Report visible conditional coverage without treating the hidden statements of
// an opaque legacy leaf as typed. This measurement is intentionally not pinned:
// adding support may increase coverage while the independent parity stays fixed.
func TestTSQLS3RealworldConditionalCoverage(t *testing.T) {
	total, accepted, typedIf, typedWhile, opaqueIf, opaqueWhile := 0, 0, 0, 0, 0, 0
	for _, path := range tsqlBoundaryFiles(t) {
		if !strings.Contains(path, "realworld/sqlserver/") {
			continue
		}
		total++
		sql, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := ParseWithDialect(string(sql), keywords.DialectSQLServer)
		if err != nil {
			ast.ReleaseAST(tree)
			continue
		}
		accepted++
		var visit func(ast.Node)
		visit = func(node ast.Node) {
			switch statement := node.(type) {
			case *ast.IfStatement:
				typedIf++
			case *ast.WhileStatement:
				typedWhile++
			case *ast.UtilityStatement:
				switch statement.Kind {
				case "IF":
					opaqueIf++
				case "WHILE":
					opaqueWhile++
				}
			}
			for _, child := range node.Children() {
				visit(child)
			}
		}
		visit(tree)
		ast.ReleaseAST(tree)
	}
	if total == 0 {
		t.Fatal("no SQL Server real-world fixtures")
	}
	t.Logf("accepted fixtures %d/%d; visible IF typed=%d opaque=%d; visible WHILE typed=%d opaque=%d", accepted, total, typedIf, opaqueIf, typedWhile, opaqueWhile)
}
