// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"encoding/json"
	"testing"
)

// The WASM parse endpoint serializes ASTs directly. Cold storage must preserve
// the literal metadata in that public JSON representation.
func TestLiteralJSONMetadata(t *testing.T) {
	for _, metadata := range []LiteralExtras{{}, {RawBackslash: true}, {Prefix: "N", RawBackslash: true}, {Prefix: "E"}} {
		lit := LiteralValue{Value: "text", Type: "string"}
		if metadata.Prefix != "" {
			lit.EnsureExtras().Prefix = metadata.Prefix
		}
		lit.SetRawBackslash(metadata.RawBackslash)
		for _, value := range []any{lit, &lit} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 4 || fields["Prefix"] == nil || fields["RawBackslash"] == nil {
				t.Fatalf("literal JSON lost metadata: %s", data)
			}
			decoded := LiteralValue{Value: "old", Type: "old"}
			decoded.EnsureExtras().Prefix = "stale"
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Value != lit.Value || decoded.Type != lit.Type || decoded.DialectExtras() != metadata || decoded.SQL() != lit.SQL() {
				t.Fatalf("literal JSON round trip changed value or metadata: %s", data)
			}
		}
	}
}

func TestLiteralJSONErrors(t *testing.T) {
	if _, err := json.Marshal(LiteralValue{Value: make(chan int)}); err == nil {
		t.Fatal("unsupported literal value must report a marshal error")
	}
	var lit LiteralValue
	if err := json.Unmarshal([]byte(`{"RawBackslash":"invalid"}`), &lit); err == nil {
		t.Fatal("invalid literal metadata must report a decode error")
	}
}

func TestLiteralJSONPartialUpdate(t *testing.T) {
	lit := LiteralValue{Value: "old", Type: "string"}
	lit.EnsureExtras().Prefix = "N"
	lit.SetRawBackslash(true)
	if err := json.Unmarshal([]byte(`{"Value":"new"}`), &lit); err != nil {
		t.Fatal(err)
	}
	if lit.Value != "new" || lit.Type != "string" || lit.DialectExtras() != (LiteralExtras{Prefix: "N", RawBackslash: true}) {
		t.Fatal("partial JSON update cleared fields absent from the input")
	}
}

// TestLiteralJSONCharset checks that a character-set introducer on a hex or
// bit literal (_binary 0x41) survives the JSON round trip, and that an
// unsafe charset is not written back as SQL.
func TestLiteralJSONCharset(t *testing.T) {
	lit := LiteralValue{Value: "0x41", Type: "hex"}
	lit.EnsureExtras().Charset = "_binary"
	want := lit.SQL()
	if want != "_binary 0x41" {
		t.Fatalf("SQL() = %q, want %q", want, "_binary 0x41")
	}
	data, err := json.Marshal(lit)
	if err != nil {
		t.Fatal(err)
	}
	var decoded LiteralValue
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.DialectExtras().Charset != "_binary" || decoded.SQL() != want {
		t.Fatalf("JSON round trip lost the charset: %s -> %q", data, decoded.SQL())
	}

	bad := LiteralValue{Value: "0x41", Type: "hex"}
	bad.EnsureExtras().Charset = "_x; DROP TABLE t"
	if got := bad.SQL(); got != "0x41" {
		t.Fatalf("unsafe charset rendered: %q", got)
	}
}
