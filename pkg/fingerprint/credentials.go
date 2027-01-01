// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/credmask"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// readsDoubleQuotesAsStrings reports whether d reads "x" as a string.
func readsDoubleQuotesAsStrings(d keywords.SQLDialect) bool {
	return d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery
}

// queryHead reports whether a statement starting with typ is a query or DML,
// which does not write a credential as a name.
func queryHead(typ models.TokenType) bool {
	switch typ {
	case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeInsert, models.TokenTypeUpdate, models.TokenTypeDelete:
		return true
	}
	return false
}

// maskURLName hides the login in a quoted name that is a URL, as DuckDB takes
// for a table.
//
//go:noinline
func maskURLName(name string) string {
	if strings.Contains(name, "://") {
		return credmask.Mask(name, 0, len(name))
	}
	return name
}

// redactCredentialNames turns the credentials that the statement at the start
// of ts writes as a name, or as a string that looks like an alias, into
// literals, which appendNormal redacts: Oracle's IDENTIFIED BY pw REPLACE old
// and CONNECT u/pw, the key of PRAGMA key, and the string after AS in MySQL's
// IDENTIFIED WITH plugin AS 'hash' and Redshift's CREDENTIALS AS. It changes ts
// in place. It runs before the loop of appendNormal, not inside: one more check
// per token slows every query down.
func redactCredentialNames(ts []models.TokenWithSpan, d keywords.SQLDialect) {
	if len(ts) > 0 && !queryHead(ts[0].Token.Type) {
		redactStatement(ts, readsDoubleQuotesAsStrings(d))
	}
}

func redactStatement(ts []models.TokenWithSpan, doubleQuotedStrings bool) {
	password := false // the statement had an IDENTIFIED BY pw
	for i := range ts {
		typ := ts[i].Token.Type
		if typ == models.TokenTypeSemicolon {
			return
		}
		if i < 2 {
			continue
		}
		if literalString(typ) || doubleQuotedStrings && typ == models.TokenTypeDoubleQuotedString {
			if ts[i-1].Token.Type == models.TokenTypeAs && authenticationString(ts[:i+1]) {
				// A string here would be kept as an alias.
				ts[i].Token = models.Token{Type: models.TokenTypeNumber, Value: "0"}
			}
			continue
		}
		var next models.TokenType
		if i+1 < len(ts) {
			next = ts[i+1].Token.Type
		}
		credential := false
		switch ts[i-1].Token.Type {
		case models.TokenTypeBy:
			credential = upperEqual(ts[i-2].Token.Value, "IDENTIFIED") && barePassword(ts[i], next)
			password = password || credential
		case models.TokenTypeReplace, models.TokenTypeSet, models.TokenTypeComma:
			// The old or new password, or the one of the next user in
			// GRANT CONNECT TO a, b IDENTIFIED BY pw1, pw2.
			credential = password && barePassword(ts[i], next)
		case models.TokenTypeDiv:
			// SQL*Plus: CONNECT u/pw@db.
			head := ts[0].Token.Value
			credential = i == 3 && (upperEqual(head, "CONNECT") || upperEqual(head, "CONN"))
		case models.TokenTypeEq, models.TokenTypeLParen:
			credential = nameToken(ts[i]) && pragmaKey(ts[:i+1])
		}
		if credential {
			ts[i].Token = models.Token{Type: models.TokenTypeSingleQuotedString}
		}
	}
}

// barePassword reports whether t, in front of a token of type next, is a
// password written as a name. BY VALUES 'hash' and BY PASSWORD 'hash' name the
// form of the string that follows, which is redacted itself.
func barePassword(t models.TokenWithSpan, next models.TokenType) bool {
	typ := t.Token.Type
	if typ != models.TokenTypeIdentifier && typ != models.TokenTypeDoubleQuotedString && !typ.IsKeyword() {
		return false
	}
	form := literalString(next) || next == models.TokenTypeQuestion || next == models.TokenTypePlaceholder
	return !form || !upperEqual(t.Token.Value, "VALUES") && !upperEqual(t.Token.Value, "PASSWORD")
}

// authenticationString reports whether the string that ends ts, after AS, is a
// credential and not an alias.
func authenticationString(ts []models.TokenWithSpan) bool {
	n := len(ts)
	return n >= 3 && upperEqual(ts[n-3].Token.Value, "CREDENTIALS") ||
		n >= 5 && ts[n-4].Token.Type == models.TokenTypeWith && upperEqual(ts[n-5].Token.Value, "IDENTIFIED")
}

// pragmaKey reports whether the name that ends ts, after = or (, is the value
// of SQLCipher's PRAGMA key or rekey. SQLite takes it in double quotes and as
// a bare name too.
func pragmaKey(ts []models.TokenWithSpan) bool {
	n := len(ts)
	if n < 4 || !upperEqual(ts[n-3].Token.Value, "KEY") && !upperEqual(ts[n-3].Token.Value, "REKEY") {
		return false
	}
	return upperEqual(ts[n-4].Token.Value, "PRAGMA") || n >= 6 && ts[n-4].Token.Type == models.TokenTypePeriod && upperEqual(ts[n-6].Token.Value, "PRAGMA")
}
