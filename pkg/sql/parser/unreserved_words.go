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

package parser

import (
	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// clauseWordTypes are words that shape a statement. Some engines (ClickHouse,
// SQLite) also take a few of them as names, but where a name is missing they
// far more often start the next clause, so they stay an error there.
var clauseWordTypes = newTokenTypeSet(
	models.TokenTypeSelect, models.TokenTypeFrom, models.TokenTypeWhere, models.TokenTypeGroup,
	models.TokenTypeOrder, models.TokenTypeHaving, models.TokenTypeLimit, models.TokenTypeUnion,
	models.TokenTypeExcept, models.TokenTypeIntersect, models.TokenTypeWith, models.TokenTypeAs,
	models.TokenTypeOn, models.TokenTypeUsing, models.TokenTypeJoin, models.TokenTypeInner,
	models.TokenTypeLeft, models.TokenTypeRight, models.TokenTypeFull, models.TokenTypeCross,
	models.TokenTypeNatural, models.TokenTypeAnd, models.TokenTypeOr, models.TokenTypeNot,
	models.TokenTypeCase, models.TokenTypeWhen, models.TokenTypeThen, models.TokenTypeElse,
	models.TokenTypeEnd, models.TokenTypeInto, models.TokenTypeBy, models.TokenTypeSet,
	models.TokenTypeValues, models.TokenTypeIn, models.TokenTypeIs, models.TokenTypeLike,
	models.TokenTypeILike, models.TokenTypeBetween, models.TokenTypeExists, models.TokenTypeDistinct,
	models.TokenTypeNull, models.TokenTypeTrue, models.TokenTypeFalse, models.TokenTypeAsc,
	models.TokenTypeDesc, models.TokenTypeFetch, models.TokenTypeFor, models.TokenTypeCast,
	models.TokenTypeCreate, models.TokenTypeInterval, models.TokenTypeCollate,
	models.TokenTypeAll, models.TokenTypeTable,
)

// isUnreservedWord reports whether the current token is a keyword of this
// parser that the dialect's engine does not reserve (hash, list, range in
// PostgreSQL), so it names a column or table where nothing else fits. The
// generic dialect takes the words that none of PostgreSQL, MySQL, SQL Server
// and Oracle reserves. Callers ask only
// after every other reading failed.
func (p *Parser) isUnreservedWord() bool {
	t := &p.currentToken.Token
	if t.Type < models.TokenRangeKeywordStart || t.Quote != 0 || clauseWordTypes.has(t.Type) ||
		t.Type == models.TokenTypeOffset && p.dialectTyped == dialect.BigQuery || // arr[OFFSET]: see sharedOperandName
		!isBareWord(t.Value) || p.isSettingsKeyword() {
		return false
	}
	if p.isGenericOrUnknownDialect() {
		return !namequote.IsReservedSomewhere(t.Value)
	}
	return !namequote.IsEngineReserved(t.Value, keywords.SQLDialect(p.dialect))
}

// isNamePartWord reports whether the current token can follow the dot of a
// qualified name although it is a keyword. PostgreSQL, MySQL, MariaDB and
// ClickHouse take any word there.
func (p *Parser) isNamePartWord() bool {
	switch p.dialectTyped {
	case dialect.PostgreSQL, dialect.MySQL, dialect.MariaDB, dialect.ClickHouse:
		t := &p.currentToken.Token
		if clauseWordTypes.has(t.Type) && p.currentPos > 0 && p.tokens[p.currentPos-1].End != p.currentToken.Start {
			return false // t.col. FROM: a forgotten column name
		}
		return t.Type >= models.TokenRangeKeywordStart && t.Quote == 0 && isBareWord(t.Value)
	}
	return p.isUnreservedWord()
}
