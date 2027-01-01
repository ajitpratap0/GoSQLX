// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compatibility

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/token"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestAPIStability_PublicInterfaces ensures public API interfaces remain stable across versions
// Breaking changes to these interfaces would break user code - must be avoided in v1.x
func TestAPIStability_PublicInterfaces(t *testing.T) {
	tests := []struct {
		name          string
		interfaceType interface{}
		methods       []string
	}{
		{
			name:          "ast.Node",
			interfaceType: (*ast.Node)(nil),
			methods:       []string{"TokenLiteral", "Children"},
		},
		{
			name:          "ast.Statement",
			interfaceType: (*ast.Statement)(nil),
			methods:       []string{"TokenLiteral", "Children", "statementNode"},
		},
		{
			name:          "ast.Expression",
			interfaceType: (*ast.Expression)(nil),
			methods:       []string{"TokenLiteral", "Children", "expressionNode"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			typ := reflect.TypeOf(tt.interfaceType).Elem()

			// Verify all required methods exist
			for _, methodName := range tt.methods {
				method, found := typ.MethodByName(methodName)
				if !found {
					t.Errorf("API BREAKAGE: Interface %s missing method %s", tt.name, methodName)
				} else {
					t.Logf("✓ %s has method %s (signature: %s)", tt.name, methodName, method.Type)
				}
			}
		})
	}
}

// TestAPIStability_PublicFunctions ensures critical public functions maintain their signatures
func TestAPIStability_PublicFunctions(t *testing.T) {
	tests := []struct {
		name         string
		function     interface{}
		expectedType string
	}{
		{
			name:         "tokenizer.GetTokenizer",
			function:     tokenizer.GetTokenizer,
			expectedType: "func() *tokenizer.Tokenizer",
		},
		{
			name:         "tokenizer.PutTokenizer",
			function:     tokenizer.PutTokenizer,
			expectedType: "func(*tokenizer.Tokenizer)",
		},
		{
			name:         "ast.NewAST",
			function:     ast.NewAST,
			expectedType: "func() *ast.AST",
		},
		{
			name:         "ast.ReleaseAST",
			function:     ast.ReleaseAST,
			expectedType: "func(*ast.AST)",
		},
		{
			name:         "ast.StatementKind",
			function:     ast.StatementKind,
			expectedType: "func(ast.Statement) string",
		},
		{
			name:         "(*ast.AST).HasOpaqueTSQL",
			function:     (*ast.AST).HasOpaqueTSQL,
			expectedType: "func(*ast.AST) bool",
		},
		{
			name:         "parser.NewParser",
			function:     parser.NewParser,
			expectedType: "func(...parser.ParserOption) *parser.Parser",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actualType := reflect.TypeOf(tt.function).String()
			if actualType != tt.expectedType {
				t.Errorf("API BREAKAGE: %s signature changed\nExpected: %s\nGot: %s",
					tt.name, tt.expectedType, actualType)
			} else {
				t.Logf("✓ %s signature stable: %s", tt.name, actualType)
			}
		})
	}
}

// TestAPIStability_PoolBehavior ensures object pool behavior remains consistent
func TestAPIStability_PoolBehavior(t *testing.T) {
	t.Run("Tokenizer_Pool_GetPut", func(t *testing.T) {
		// Get tokenizer from pool
		tkz1 := tokenizer.GetTokenizer()
		if tkz1 == nil {
			t.Fatal("GetTokenizer() returned nil - API broken")
		}

		// Return to pool
		tokenizer.PutTokenizer(tkz1)

		// Get again - should work
		tkz2 := tokenizer.GetTokenizer()
		if tkz2 == nil {
			t.Fatal("GetTokenizer() after Put returned nil - pool broken")
		}

		tokenizer.PutTokenizer(tkz2)
		t.Log("✓ Tokenizer pool Get/Put behavior stable")
	})

	t.Run("AST_Pool_NewRelease", func(t *testing.T) {
		// Create AST from pool
		astObj1 := ast.NewAST()
		if astObj1 == nil {
			t.Fatal("NewAST() returned nil - API broken")
		}

		// Release to pool
		ast.ReleaseAST(astObj1)

		// Create again - should work
		astObj2 := ast.NewAST()
		if astObj2 == nil {
			t.Fatal("NewAST() after Release returned nil - pool broken")
		}

		ast.ReleaseAST(astObj2)
		t.Log("✓ AST pool New/Release behavior stable")
	})
}

// TestAPIStability_TokenTypes ensures token type constants remain stable
func TestAPIStability_TokenTypes(t *testing.T) {
	// Critical token types that must not change - verify models.TokenType constants exist
	// and have non-zero values. The legacy string-based token.Type was removed in #215.
	tests := []struct {
		name        string
		actualValue models.TokenType
	}{
		{"Select", models.TokenTypeSelect},
		{"From", models.TokenTypeFrom},
		{"Where", models.TokenTypeWhere},
		{"Insert", models.TokenTypeInsert},
		{"Update", models.TokenTypeUpdate},
		{"Delete", models.TokenTypeDelete},
		{"Alter", models.TokenTypeAlter},
		{"Drop", models.TokenTypeDrop},
		{"Table", models.TokenTypeTable},
		{"Identifier", models.TokenTypeIdentifier},
		{"Number", models.TokenTypeNumber},
		{"String", models.TokenTypeString},
		{"EOF", models.TokenTypeEOF},
		{"Illegal", models.TokenTypeIllegal},
	}

	for _, tt := range tests {
		t.Run("TokenType_"+tt.name, func(t *testing.T) {
			if tt.actualValue == models.TokenTypeUnknown {
				t.Errorf("Token type %s has zero/unknown value", tt.name)
			} else {
				t.Logf("✓ TokenType %s stable: %d (%s)", tt.name, tt.actualValue, tt.actualValue.String())
			}
		})
	}

	// Verify token.Token struct has the expected fields
	tok := token.Token{Type: models.TokenTypeSelect, Literal: "SELECT"}
	if !tok.IsType(models.TokenTypeSelect) {
		t.Error("token.Token.IsType() not working correctly")
	}
}

// TestAPIStability_ParserOutput ensures parser output structure remains compatible
func TestAPIStability_ParserOutput(t *testing.T) {
	sql := "SELECT id, name FROM users WHERE active = true"

	// Tokenize
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("Tokenization failed: %v", err)
	}

	// Parse directly from model tokens
	p := parser.NewParser()
	defer p.Release()
	astObj, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		t.Fatalf("Parsing failed: %v", err)
	}

	// Verify AST structure
	if astObj == nil {
		t.Fatal("Parser returned nil AST")
	}

	if len(astObj.Statements) == 0 {
		t.Fatal("Parser returned empty statements")
	}

	// Verify statement type
	stmt := astObj.Statements[0]
	selectStmt, ok := stmt.(*ast.SelectStatement)
	if !ok {
		t.Fatalf("Expected *ast.SelectStatement, got %T", stmt)
	}

	// Verify basic structure exists
	if selectStmt.Columns == nil {
		t.Error("SelectStatement.Columns is nil - API structure changed")
	}

	if selectStmt.From == nil {
		t.Error("SelectStatement.From is nil - API structure changed")
	}

	t.Log("✓ Parser output structure stable")
}

// TestAPIStability_ErrorHandling ensures error handling remains consistent
func TestAPIStability_ErrorHandling(t *testing.T) {
	t.Run("Invalid_SQL_Returns_Error", func(t *testing.T) {
		invalidSQL := "SELECT FROM WHERE"

		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)

		tokens, err := tkz.Tokenize([]byte(invalidSQL))
		if err != nil {
			// Tokenization error is expected
			t.Logf("✓ Tokenization error handling stable: %v", err)
			return
		}

		p := parser.NewParser()
		defer p.Release()
		_, err = p.ParseFromModelTokens(tokens)
		if err == nil {
			t.Error("Parser should return error for invalid SQL - error handling broken")
		} else {
			t.Logf("✓ Parser error handling stable: %v", err)
		}
	})

	t.Run("Empty_SQL_Handling", func(t *testing.T) {
		emptySQL := ""

		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)

		tokens, err := tkz.Tokenize([]byte(emptySQL))
		// Empty SQL should not crash - verify stable behavior
		if err != nil {
			t.Logf("✓ Empty SQL handling stable (returns error): %v", err)
		} else {
			t.Logf("✓ Empty SQL handling stable (tokenizes to %d tokens)", len(tokens))
		}
	})
}

// TestAPIStability_ConcurrentUsage ensures concurrent usage patterns remain safe
func TestAPIStability_ConcurrentUsage(t *testing.T) {
	const goroutines = 100
	const iterations = 10

	sql := "SELECT * FROM users"

	// Use separate channels for error reporting and completion tracking
	type result struct {
		goroutineID int
		err         error
	}
	results := make(chan result, goroutines)

	// Launch concurrent tokenization
	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer func() {
				if r := recover(); r != nil {
					results <- result{id, fmt.Errorf("PANIC: %v", r)}
					return
				}
				results <- result{id, nil}
			}()

			for j := 0; j < iterations; j++ {
				tkz := tokenizer.GetTokenizer()
				if tkz == nil {
					t.Errorf("GetTokenizer() returned nil in goroutine %d", id)
					return
				}
				_, err := tkz.Tokenize([]byte(sql))
				if err != nil {
					t.Errorf("Tokenization failed in goroutine %d: %v", id, err)
				}
				tokenizer.PutTokenizer(tkz)
			}
		}(i)
	}

	// Collect results with timeout
	errorCount := 0
	for i := 0; i < goroutines; i++ {
		res := <-results
		if res.err != nil {
			t.Errorf("Goroutine %d failed: %v", res.goroutineID, res.err)
			errorCount++
		}
	}

	if errorCount > 0 {
		t.Errorf("Concurrent usage stability compromised: %d/%d goroutines failed", errorCount, goroutines)
	} else {
		t.Logf("✓ Concurrent usage stable (%d goroutines × %d iterations)", goroutines, iterations)
	}
}

// TestAPIStability_TSQLStructFields pins the additive procedural API. Extra fields
// remain allowed in v1.x, but published fields and their types must stay available.
func TestAPIStability_TSQLStructFields(t *testing.T) {
	tests := []struct {
		name   string
		value  any
		fields map[string]string
	}{
		{"StmtSpan", ast.StmtSpan{}, map[string]string{"Pos": "models.Location", "End": "models.Location"}},
		{"BlockStatement", ast.BlockStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Body": "[]ast.Statement", "Unterminated": "ast.StatementMarks", "Text": "string"}},
		{"TryCatchStatement", ast.TryCatchStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Try": "[]ast.Statement", "Catch": "[]ast.Statement", "TryUnterminated": "ast.StatementMarks", "CatchUnterminated": "ast.StatementMarks", "Text": "string"}},
		{"IfStatement", ast.IfStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Branches": "[]*ast.IfBranch", "Else": "ast.Statement", "Unterminated": "ast.StatementMarks", "Text": "string"}},
		{"IfBranch", ast.IfBranch{}, map[string]string{"Condition": "ast.Expression", "Then": "ast.Statement", "Pos": "models.Location"}},
		{"WhileStatement", ast.WhileStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Condition": "ast.Expression", "Body": "ast.Statement", "BodyUnterminated": "bool", "Text": "string"}},
		{"DeclareStatement", ast.DeclareStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Vars": "[]*ast.VariableDecl", "Cursor": "*ast.CursorDecl"}},
		{"VariableDecl", ast.VariableDecl{}, map[string]string{"Name": "string", "DataType": "string", "Default": "ast.Expression", "TableDef": "string", "IsCursor": "bool", "Pos": "models.Location"}},
		{"CursorDecl", ast.CursorDecl{}, map[string]string{"Name": "string", "Options": "[]string", "Query": "ast.Statement", "ReadOnly": "bool", "ForUpdate": "bool", "UpdateOf": "[]string", "Pos": "models.Location"}},
		{"SetVariableStatement", ast.SetVariableStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Variable": "string", "Operator": "string", "Value": "ast.Expression", "Cursor": "*ast.CursorDecl"}},
		{"PrintStatement", ast.PrintStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Message": "ast.Expression"}},
		{"ReturnStatement", ast.ReturnStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Value": "ast.Expression", "Query": "ast.Statement"}},
		{"ThrowStatement", ast.ThrowStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Number": "ast.Expression", "Message": "ast.Expression", "State": "ast.Expression"}},
		{"RaiserrorStatement", ast.RaiserrorStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Message": "ast.Expression", "Severity": "ast.Expression", "State": "ast.Expression", "Args": "[]ast.Expression", "Options": "[]string"}},
		{"WaitForStatement", ast.WaitForStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Kind": "string", "Value": "ast.Expression"}},
		{"ExecStatement", ast.ExecStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan", "Keyword": "string", "ReturnVar": "string", "Module": "ast.ObjectName", "ModuleVar": "string", "Args": "[]*ast.ExecArg", "Dynamic": "[]ast.Expression", "DynamicArgs": "[]*ast.ExecArg", "As": "string", "AsName": "string", "AtServer": "string", "AtSource": "string", "Options": "string"}},
		{"ExecArg", ast.ExecArg{}, map[string]string{"Name": "string", "Value": "ast.Expression", "Default": "bool", "Output": "bool", "Pos": "models.Location"}},
		{"CursorOpStatement", ast.CursorOpStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Op": "string", "Global": "bool", "Cursor": "string", "FetchDir": "string", "Offset": "ast.Expression", "Into": "[]string"}},
		{"BreakStatement", ast.BreakStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan"}},
		{"ContinueStatement", ast.ContinueStatement{}, map[string]string{"Text": "string", "StmtSpan": "ast.StmtSpan"}},
		{"GotoStatement", ast.GotoStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Label": "string"}},
		{"LabelStatement", ast.LabelStatement{}, map[string]string{"StmtSpan": "ast.StmtSpan", "Name": "string"}},
		{"CreateRoutineStatement", ast.CreateRoutineStatement{}, map[string]string{"Text": "string", "ParamsParens": "bool", "OmitAs": "bool", "BodyUnterminated": "ast.StatementMarks", "StmtSpan": "ast.StmtSpan", "Kind": "string", "Keyword": "string", "Alter": "bool", "OrAlter": "bool", "Name": "ast.ObjectName", "Params": "[]*ast.RoutineParam", "Header": "string", "Body": "[]ast.Statement", "External": "string"}},
		{"RoutineParam", ast.RoutineParam{}, map[string]string{"Name": "string", "DataType": "string", "Default": "ast.Expression", "Output": "bool", "ReadOnly": "bool", "Varying": "bool", "Null": "bool", "NotNull": "bool", "Out": "bool", "Pos": "models.Location"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields := structFields(reflect.TypeOf(tt.value))
			for name, want := range tt.fields {
				field, ok := fields[name]
				if !ok {
					t.Errorf("API BREAKAGE: %s missing field %s", tt.name, name)
					continue
				}
				if got := field.Type.String(); got != want {
					t.Errorf("API BREAKAGE: %s.%s type = %s, want %s", tt.name, name, got, want)
				}
				if name == "StmtSpan" && !field.Anonymous {
					t.Errorf("API BREAKAGE: %s.StmtSpan must remain embedded", tt.name)
				}
			}
		})
	}
	execField, ok := structFields(reflect.TypeOf(ast.InsertDialectFields{}))["Exec"]
	if !ok || execField.Type != reflect.TypeOf((*ast.ExecStatement)(nil)) {
		t.Error("API BREAKAGE: InsertDialectFields.Exec must be *ast.ExecStatement")
	}
}

// structFields indexes the direct fields of a struct type by name.
func structFields(typ reflect.Type) map[string]reflect.StructField {
	fields := make(map[string]reflect.StructField, typ.NumField())
	for i := range typ.NumField() {
		f := typ.Field(i)
		fields[f.Name] = f
	}
	return fields
}
