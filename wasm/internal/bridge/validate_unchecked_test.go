// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"reflect"
	"strings"
	"testing"
)

// legacyValidateJSON is what wasm/main.go validate() computed before the
// parse-once change: Validate, then UncheckedStatements only for valid input.
func legacyValidateJSON(sql, dialect string) string {
	err := Validate(sql, dialect)
	if err == nil {
		return ValidateResultJSON(nil, UncheckedStatements(sql, dialect))
	}
	return ValidateResultJSON(err, nil)
}

// TestValidateWithUncheckedMatchesLegacy compares the single-parse validate
// with Validate followed by UncheckedStatements over the corpus, truncated and
// extended (invalid) variants, empty input, procedural input and an unknown
// dialect: same error, same unchecked list, same JSON bytes.
func TestValidateWithUncheckedMatchesLegacy(t *testing.T) {
	inputs := bridgeCorpusInputs(t)
	for _, sql := range []string{
		"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x*2; END; SELECT f(1) FROM dual",
		"BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH",
		"CREATE PROCEDURE p AS BEGIN SELECT 1; END",
		"DO $$ BEGIN PERFORM 1; END $$",
		"SELECT 1 GO SELECT 2",
		// Oracle SQL*Plus execute lines: "/" alone is a terminator for
		// Validate, but "/ -- c" is division to Parse (source-aware).
		"SELECT 1\n/ -- c\n2 FROM dual",
		"SELECT 1\n/ /* c */\n2 FROM dual",
		"SELECT 10\n/ -- c\n2 FROM dual;",
		"BEGIN NULL; END;\n/ -- run\nSELECT 1 FROM dual",
		"BEGIN NULL; END;\n/\nSELECT 1 FROM dual",
		"SELECT 1 FROM dual\n/",
		"\n\t", ";", " ; ;", "/*! SET x=1 */", "/*+ hint */",
	} {
		for _, d := range []string{"", "oracle", "sqlserver", "postgresql", "mysql", "bogus", "MSSQL"} {
			inputs = append(inputs, bridgeInput{sql, d})
		}
	}
	for _, in := range inputs {
		wantErr := Validate(in.sql, in.dialect)
		wantUnchecked := UncheckedStatements(in.sql, in.dialect)
		if wantErr != nil {
			wantUnchecked = nil
		}
		gotUnchecked, gotErr := ValidateWithUnchecked(in.sql, in.dialect)
		if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
			t.Fatalf("sql=%q dialect=%q: error %v, want %v", in.sql, in.dialect, gotErr, wantErr)
		}
		if len(gotUnchecked) != len(wantUnchecked) || (len(wantUnchecked) > 0 && !reflect.DeepEqual(gotUnchecked, wantUnchecked)) {
			t.Fatalf("sql=%q dialect=%q: unchecked %+v, want %+v", in.sql, in.dialect, gotUnchecked, wantUnchecked)
		}
		if got, want := ValidateResultJSON(gotErr, gotUnchecked), legacyValidateJSON(in.sql, in.dialect); got != want {
			t.Fatalf("sql=%q dialect=%q: JSON %s, want %s", in.sql, in.dialect, got, want)
		}
	}
}

// TestPooledResponseStringsSurviveBufferReuse checks that the encoders copy
// their output before the pooled buffer is reused, including a large response
// followed by small ones that overwrite the same buffer.
func TestPooledResponseStringsSurviveBufferReuse(t *testing.T) {
	big := HighlightJSON(Highlight(wasmBenchQueries[2].sql, ""))
	want := strings.Clone(big) // independent of the pooled buffer
	for range 50 {
		_ = ValidateJSON(nil)
		_ = TextJSON(TextResponse{Result: "x"})
		_ = LintJSON(LintResponse{Passed: true})
		_ = ValidateResultJSON(nil, nil)
		_ = AnalyzeJSON(AnalyzeResponse{ParseError: "boom"})
	}
	if big != want {
		t.Fatal("a returned response string changed after later encodes")
	}
	if again := HighlightJSON(Highlight(wasmBenchQueries[2].sql, "")); again != want {
		t.Fatal("encoding the same input twice gave different bytes")
	}
}
