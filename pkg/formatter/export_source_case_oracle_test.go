// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// SourceCaseWord is an occurrence of a case-significant word as
// RestoreSourceCase pairs it: its text and whether it is delimited (a
// delimited output word is never changed).
type SourceCaseWord struct {
	Value     string
	Delimited bool
}

// SourceCasePairs returns what RestoreSourceCase pairs for the rendered SQL
// out and the source tokens src: per class (the upper-case form of a word),
// the source occurrences and the output occurrences in order. The n-th
// output occurrence of a class takes the spelling of the n-th source one.
// It returns nil maps when out does not tokenize.
func SourceCasePairs(out string, src []models.TokenWithSpan, dialect string) (source, output map[string][]SourceCaseWord) {
	source = classWords(src)
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, out)
	if err != nil {
		return nil, nil
	}
	return source, classWords(toks)
}

// classWords groups the name occurrences of toks by upper-case form, as
// sourceWords and restoreSpellings select them.
func classWords(toks []models.TokenWithSpan) map[string][]SourceCaseWord {
	words := map[string][]SourceCaseWord{}
	for i := range toks {
		if !nameOccurrence(toks, i) {
			continue
		}
		v := toks[i].Token.Value
		key := strings.ToUpper(v)
		words[key] = append(words[key], SourceCaseWord{Value: strings.Clone(v), Delimited: toks[i].Token.Quote != 0})
	}
	return words
}
