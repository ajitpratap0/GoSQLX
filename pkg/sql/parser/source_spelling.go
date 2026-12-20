// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/tokclass"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Source spellings of a format parse.
//
// The format entry points end with formatter.RestoreSourceCase, which gives
// every case-significant word of the output (an unquoted word the tokenizer
// does not read as a keyword) the spelling it has in the source. The renderer
// writes names as the source spells them, but a word the parser reads as
// syntax (INTERVAL '1' day, EXTRACT, LATERAL, QUALIFY in dialects that do not
// reserve them) in a canonical upper case. RestoreSourceCase is therefore an
// identity when every such word is spelled in upper case in the source, and
// a format parse certifies that: the word helpers note each word they match
// (noteSyntaxWord), and ParseTokensForFormat certifies only parses whose
// noted words are all upper case, of statements whose grammar notes every
// such word (sourceCaseCertified). internal/spellgate skips the post-pass for
// a certified parse.
//
// A word noted but then written as the source spells it (a name that matched
// a syntax word in lookahead) only makes certification fail more often, so
// noting too much is safe; a word the renderer canonicalises that no site
// notes is the failure mode, which the source-case oracle and the shadow
// check (internal/spellgate, gosqlx_spellcheck) guard.

// Bits of Parser.spell.
const (
	// spellFormat marks a format parse (ParseTokensForFormat). Every note
	// site tests it first, so plain parsing never notes.
	spellFormat uint8 = 1 << iota
	// spellNonUpper: a word read as syntax may be a case-significant
	// source word with a lower-case letter.
	spellNonUpper
	// spellTaint: the parse met a construct whose source spellings the
	// gate does not vouch for: a statement kind it does not certify nested
	// in one it does (a data-modifying CTE body), a data type the renderer
	// quotes whole (noteDataType), or "@@ name" written apart.
	spellTaint
)

// noteWord notes the current token as a word read as syntax (see
// noteSyntaxWord). Call it where a word helper or a direct comparison has
// matched an unquoted word the token type alone did not decide.
func (p *Parser) noteWord() {
	if p.spell&spellFormat != 0 {
		p.noteSyntaxWord(p.currentToken)
	}
}

// noteWordAt is noteWord for the token n positions ahead of the current one
// (lookahead that matched a word).
func (p *Parser) noteWordAt(n int) {
	if p.spell&spellFormat != 0 {
		p.noteSyntaxWordAhead(n)
	}
}

// noteDataType returns typ, the text of a data type the parser read, after
// tainting a format parse when the renderer writes typ as one quoted name
// (ast.QuoteDataType): the words of typ then leave RestoreSourceCase's
// pairing, as in ClickHouse 0::A(!0 0), written 0::"A(! 0 0)".
func (p *Parser) noteDataType(typ string) string {
	if p.spell&spellFormat != 0 {
		p.noteQuotedDataType(typ)
	}
	return typ
}

// noteQuotedDataType is the format-mode half of noteDataType.
//
//go:noinline
func (p *Parser) noteQuotedDataType(typ string) {
	if ast.QuoteDataType(typ) != typ {
		p.taintSpelling()
	}
}

// taintSpelling marks the parse as one the gate does not certify.
func (p *Parser) taintSpelling() {
	if p.spell&spellFormat != 0 {
		p.spell |= spellTaint
	}
}

// noteClauseOrder taints a format parse that wrote a clause out of the
// order the renderer writes it in. A parser that accepts optional clauses
// in any order but stores them in fixed fields calls it with the clause's
// rank in the renderer's order (counting from 1) and *last, the rank of the
// clause before it (0 at the start). A clause that does not follow every
// earlier one in that order (rank < *last), or that repeats when the
// renderer writes it once (rank == *last and not repeatable: a repeat
// overwrites or merges, and its words are dropped), moves or drops source
// words, which shifts RestoreSourceCase's pairing of words equal ignoring
// case ("* REPLACE (x AS y) EXCEPT (X)", written "* EXCEPT (X) REPLACE (x AS
// y)"). The canonical order keeps certification.
func (p *Parser) noteClauseOrder(last *uint8, rank uint8, repeatable bool) {
	if rank < *last || rank == *last && !repeatable {
		p.taintSpelling()
	}
	*last = rank
}

// noteSyntaxWord records that t, a word the parser read as syntax, has a
// lower-case letter, unless t cannot be a case-significant source word (a
// keyword the tokenizer typed as one: the renderer's keyword case applies to
// those, never RestoreSourceCase). A string literal or delimited name read
// as syntax (UNPIVOT 'INCLUDE' NULLS, WITH "ORDINALITY") taints the parse:
// the renderer writes it as a bare word, which adds a name occurrence or
// drops a delimited one and shifts RestoreSourceCase's pairing.
//
//go:noinline
func (p *Parser) noteSyntaxWord(t *models.TokenWithSpan) {
	typ := t.Token.Type
	if t.Token.Quote != 0 || typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd ||
		typ == models.TokenTypeIdentifier && (t.Start.Line != t.End.Line || t.End.Column-t.Start.Column != len(t.Token.Value)) {
		// The last case is a name whose backquotes the tokenizer dropped
		// (sourceQuoting).
		p.spell |= spellTaint
		return
	}
	if !maySpellSourceWord(typ) {
		return
	}
	v := t.Token.Value
	for i := 0; i < len(v); i++ {
		if c := v[i]; 'a' <= c && c <= 'z' {
			p.spell |= spellNonUpper
			return
		}
	}
}

// noteSyntaxWordAhead is noteSyntaxWord for the token n positions ahead.
//
//go:noinline
func (p *Parser) noteSyntaxWordAhead(n int) {
	if i := p.currentPos + n; i >= 0 && i < len(p.tokens) {
		p.noteSyntaxWord(&p.tokens[i])
	}
}

// maySpellSourceWord reports whether a parser token of type typ may be a
// word RestoreSourceCase restores: not a number or string literal, and not
// a keyword unless preprocessing gave an identifier the keyword's type
// (tokclass.IdentifierKeywordType: ANY, SOME, LATERAL, ...), which the
// source tokens still hold as an identifier.
func maySpellSourceWord(typ models.TokenType) bool {
	if typ.IsKeyword() {
		return identifierBornKeyword(typ)
	}
	return typ != models.TokenTypeNumber &&
		!(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd)
}

// identifierBorn holds, by token type, the keyword types preprocessing gives
// identifier tokens (tokclass.IdentifierKeywordType).
var identifierBorn = func() (set [models.TokenRangeKeywordEnd]bool) {
	for _, w := range tokclass.IdentifierRemapKeys() {
		if typ := tokclass.IdentifierKeywordType(w); typ >= 0 && typ < models.TokenRangeKeywordEnd {
			set[typ] = true
		}
	}
	return set
}()

// identifierBornKeyword reports whether a keyword of type typ may have been
// an identifier token in the source.
func identifierBornKeyword(typ models.TokenType) bool {
	return typ >= 0 && typ < models.TokenRangeKeywordEnd && identifierBorn[typ]
}

// sourceCaseCertified returns the certificate of the format parse that built
// tree from sql: it is OK when the parse certifies its source spellings: no word read as syntax had a lower-case
// letter, nothing tainted the parse, every statement is of a kind whose
// grammar notes its syntax words, sql is ASCII (case folding beyond
// ASCII, such as "ſ" to "S", is left to RestoreSourceCase) and every quoted
// name of tokens, the source tokens, comes out unchanged (sourceQuoting).
func (p *Parser) sourceCaseCertified(tree *ast.AST, tokens []models.TokenWithSpan, sql string) spellgate.Certificate {
	if p.spell != spellFormat || tree == nil {
		return spellgate.Certificate{}
	}
	for _, stmt := range tree.Statements {
		switch stmt.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
		default:
			return spellgate.Certificate{}
		}
	}
	if !isASCIIText(sql) {
		return spellgate.Certificate{}
	}
	return sourceQuoting(tokens)
}

// sourceQuoting returns the certificate of tokens, the source tokens of a
// parse that certifies its spellings otherwise: it counts their string
// literals and delimited tokens (for spellgate.Quoted) and is OK when the
// renderer writes every quoted name (or double-quoted string) of tokens
// back with its value unchanged, as RestoreSourceCase, which pairs these as
// words by their unquoted value, needs. It does not for a value with a '.',
// as the AST keeps a qualified name as one dotted string and the renderer
// splits it at every dot ("a." comes out as a.""), nor for one starting with
// '@' or '{', which it writes bare as a stage reference, variable or query
// parameter (and MySQL then reads "@a"."b", written @a.b, as one variable).
//
// The MySQL tokenizer drops the backquotes of `name` without recording a
// quote; such a token spans more of the (ASCII) source than its value.
func sourceQuoting(tokens []models.TokenWithSpan) spellgate.Certificate {
	c := spellgate.Certificate{OK: true}
	for i := range tokens {
		tw := &tokens[i]
		t := &tw.Token
		switch t.Quote {
		case '"', '`', '[':
		case 0:
			if t.Type != models.TokenTypeIdentifier ||
				tw.Start.Line == tw.End.Line && tw.End.Column-tw.Start.Column == len(t.Value) {
				if t.Type >= models.TokenRangeStringStart && t.Type < models.TokenRangeStringEnd {
					c.Literals++
				} else if t.Type >= models.TokenTypeWord && t.Type <= models.TokenTypePlaceholder &&
					(tw.Start.Line != tw.End.Line || tw.End.Column-tw.Start.Column != len(t.Value)) {
					// A bare token whose value is not its source text (the
					// placeholder @N'!s' valued "@!s"): the renderer writes
					// the value, which lexes as other tokens, a name among
					// them.
					return spellgate.Certificate{}
				}
				continue
			}
		default:
			if t.Type >= models.TokenRangeStringStart && t.Type < models.TokenRangeStringEnd {
				c.Literals++
			}
			continue
		}
		c.Delimited++
		v := t.Value
		if v != "" && (v[0] == '@' || v[0] == '{') || strings.IndexByte(v, '.') >= 0 {
			return spellgate.Certificate{}
		}
	}
	return c
}

// isASCIIText reports whether s has no byte outside ASCII.
func isASCIIText(s string) bool {
	var high byte
	for i := 0; i < len(s); i++ {
		high |= s[i]
	}
	return high < 0x80
}

// formatParse is the parsehook.Releaser of a format parse: it returns the
// parser to the pool. A struct of one pointer converts to an interface
// without allocating.
type formatParse struct{ p *Parser }

// Release returns the parser of the format parse to the pool.
func (f formatParse) Release() { PutParser(f.p) }

// parseTokensForFormat is internal/parsehook.ParseTokensForFormat.
func parseTokensForFormat(tokens []models.TokenWithSpan, sql string, d keywords.SQLDialect) (*ast.AST, spellgate.Certificate, parsehook.Releaser, error) {
	p := GetParser()
	release := formatParse{p}
	var (
		tree *ast.AST
		err  error
	)
	if d == keywords.DialectOracle {
		// The SQL*Plus execute-line check reads the source text
		// (parseWithSource), as parser.ParseWithDialect does.
		in := sqlText{s: sql, isString: true}
		if len(tokens) == 0 {
			return nil, spellgate.Certificate{}, release, in.noStatementsError(tokens)
		}
		p.ApplyOptions(WithDialect(string(d)))
		p.spell = spellFormat
		tree, err = p.parseWithSource(tokens, in)
	} else {
		if d != "" {
			p.ApplyOptions(WithDialect(string(d)))
		}
		p.spell = spellFormat
		tree, err = p.ParseFromModelTokens(tokens)
	}
	if err != nil {
		return nil, spellgate.Certificate{}, release, err
	}
	return tree, p.sourceCaseCertified(tree, tokens, sql), release, nil
}

func init() {
	parsehook.ParseTokensForFormat = parseTokensForFormat
}
