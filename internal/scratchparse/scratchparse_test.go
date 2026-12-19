package scratchparse

import (
	"context"
	"testing"
)

func TestParserNotLinked(t *testing.T) {
	for _, name := range []string{"Parse", "ParseContext"} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				message, ok := recover().(string)
				if !ok || message != "scratchparse: parser not linked" {
					t.Fatalf("panic = %v, want scratchparse: parser not linked", message)
				}
			}()
			if name == "Parse" {
				_, _ = Parse(nil, nil)
			} else {
				_, _ = ParseContext(context.Background(), nil, nil)
			}
		})
	}
}
