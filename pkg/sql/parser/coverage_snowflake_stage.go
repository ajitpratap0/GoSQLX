// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// coverageStageLocationAhead screens for the stage spellings that need a
// structured location. Ordinary @stage references keep their existing AST.
func (p *Parser) coverageStageLocationAhead() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeSingleQuotedString, models.TokenTypeString:
		v := p.currentToken.Token.Value
		if len(v) < 2 || v[0] != '@' {
			return false
		}
		c := v[1]
		return c == '"' || c == '%' || c == '~' || c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80
	case models.TokenTypeAtSign:
		if !p.nextAdjacent(1) {
			return false
		}
		return p.peekAt(1).Token.Quote == '"' ||
			p.peekTypeAt(1) == models.TokenTypeMod && p.nextAdjacent(2) && p.peekAt(2).Token.Quote == '"'
	case models.TokenTypePlaceholder:
		for i := 1; p.peekTypeAt(i) == models.TokenTypePeriod && p.nextAdjacent(i) && p.nextAdjacent(i+1); i += 2 {
			next := p.peekAt(i + 1).Token
			if next.Quote == '"' || next.Type == models.TokenTypeMod {
				return true
			}
			if next.Type != models.TokenTypeIdentifier {
				break
			}
		}
	}
	return false
}

func (p *Parser) parseCoverageStageInto(ref *ast.TableReference, lateral bool) error {
	var err error
	*ref, err = p.parseCoverageStageRef(lateral)
	return err
}

func (p *Parser) parseCoverageStageRef(lateral bool) (ast.TableReference, error) {
	if !p.coverageStageLocationAhead() {
		return p.parseLegacyStageRef(lateral)
	}
	quoted := p.isStringLiteral()
	text := p.currentToken.Token.Value
	end := p.currentPos + 1
	if !quoted {
		var name strings.Builder
		stop := p.valueRunEnd()
		end = p.currentPos
		for end < stop && p.tokens[end].Token.Type != models.TokenTypeLongArrow {
			p.writeTokenSource(&name, &p.tokens[end])
			end++
		}
		text = name.String()
	}
	stage, ok := decodeCoverageStageLocation(text, quoted)
	if !ok {
		return ast.TableReference{}, p.expectedError("stage location")
	}
	p.seek(end)
	if p.matchType(models.TokenTypeLParen) {
		if err := p.parseCoverageStageOptions(stage); err != nil {
			return ast.TableReference{}, err
		}
	}
	return ast.TableReference{
		Lateral: lateral, Stage: true,
		Modifiers: &ast.TableModifiers{Dialect: &ast.DialectTable{StageLocation: stage}},
	}, nil
}

func (p *Parser) parseLegacyStageRef(lateral bool) (ast.TableReference, error) {
	name := p.parseSnowflakeStageName()
	for p.isType(models.TokenTypeDiv) {
		adjacent := p.nextAdjacent(1)
		p.advance() // Consume /
		name += "/"
		if adjacent { // FROM @stage/dir/ AS s: the path ends at the space
			name += p.parseStagePathSegment()
		}
	}
	ref := ast.TableReference{Name: name, Lateral: lateral, Stage: true}
	if p.isType(models.TokenTypeLParen) {
		var err error
		if ref.TableFunc, err = p.parseFunctionCall(name); err != nil {
			return ref, err
		}
	}
	return ref, nil
}

// decodeCoverageStageLocation splits the location into identifier parts, the
// stage kind and the path. A slash in a delimited name isn't a path separator.
func decodeCoverageStageLocation(text string, quoted bool) (*ast.StageLocation, bool) {
	text, ok := strings.CutPrefix(text, "@")
	if !ok || text == "" {
		return nil, false
	}
	stage := &ast.StageLocation{Quoted: quoted}
	if strings.HasPrefix(text, "~") {
		stage.User, text = true, text[1:]
	} else {
		for {
			if strings.HasPrefix(text, "%") {
				stage.Table, text = true, text[1:]
			}
			part, rest, ok := decodeCoverageStagePart(text)
			if !ok {
				return nil, false
			}
			stage.Parts = append(stage.Parts, part)
			text = rest
			if !strings.HasPrefix(text, ".") {
				break
			}
			if stage.Table || len(stage.Parts) == 3 {
				return nil, false
			}
			text = text[1:]
		}
	}
	if text != "" && (text[0] != '/' || !quoted && !ast.ValidBareStagePath(text)) {
		return nil, false
	}
	stage.Path = text
	return stage, true
}

func decodeCoverageStagePart(text string) (ast.Ident, string, bool) {
	if strings.HasPrefix(text, "\"") {
		for i := 1; i < len(text); i++ {
			if text[i] != '"' {
				continue
			}
			if i+1 < len(text) && text[i+1] == '"' {
				i++
				continue
			}
			part := ast.Ident{Name: strings.ReplaceAll(text[1:i], "\"\"", "\""), Quote: ast.NameQuote(0).WithPart(0).WithStyle('"')}
			return part, text[i+1:], part.Name != ""
		}
		return ast.Ident{}, "", false
	}
	i := strings.IndexAny(text, "./")
	if i < 0 {
		i = len(text)
	}
	name := text[:i]
	return ast.Ident{Name: name}, text[i:], ast.ValidBareStagePart(name)
}

func (p *Parser) parseCoverageStageOptions(stage *ast.StageLocation) error {
	var fileFormat, pattern bool
	for {
		arg := &ast.NamedArgument{Name: p.currentToken.Token.Value, Pos: p.currentLocation(), Bare: true}
		switch {
		case !fileFormat && p.acceptWords("FILE_FORMAT"):
			fileFormat = true
		case !pattern && p.acceptWords("PATTERN"):
			pattern = true
		default:
			return p.expectedError("FILE_FORMAT or PATTERN")
		}
		if !p.matchType(models.TokenTypeRArrow) || !p.isStringLiteral() {
			return p.expectedError("=> followed by a stage option string")
		}
		arg.Value = p.parseStringLiteralExpr()
		stage.Options = append(stage.Options, arg)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after stage options")
	}
	return nil
}
