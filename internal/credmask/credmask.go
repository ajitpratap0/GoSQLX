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

// Package credmask hides credentials in SQL that is quoted in an error message.
//
// Error messages quote the source around an error, and callers log errors.
// CREATE USER u IDENTIFIED BY 'pw' with a stray quote would so put the
// password into a log, although the caller never asked for the SQL. In a
// statement that names a credential, the literals after that name become
// asterisks. The mask replaces byte for byte, so positions stay valid.
//
// It is a guard for messages, not a redactor for arbitrary text: a secret in
// a statement that does not say it is one (WHERE note = 'pw') stays visible.
package credmask

import "strings"

// credentialWordAt reports whether s starts with a part of a word (password,
// OLD_PASSWORD, aws_secret_access_key) that says a credential follows.
func credentialWordAt(s string) bool {
	switch s[0] | 0x20 {
	case 'a':
		return hasAnyFoldPrefix(s, "access_key", "accesskey", "account_key", "accountkey", "api_key", "apikey", "api-key", "authentication_string")
	case 'c':
		// crypt(), encrypt(), AES_DECRYPT(), pgp_sym_encrypt_bytea().
		return hasFoldPrefix(s, "credential") || hasFoldPrefix(s, "crypt") && isCall(s)
	case 'e':
		return hasFoldPrefix(s, "encryption_key")
	case 'i':
		return hasFoldPrefix(s, "identified")
	case 'k':
		return hasAnyFoldPrefix(s, "key_source", "keyset_from")
	case 'm':
		return hasFoldPrefix(s, "master_key")
	case 'p':
		return hasAnyFoldPrefix(s, "passw", "passphrase", "pwd", "private_key")
	case 's':
		return hasAnyFoldPrefix(s, "secret", "symmetric_key", "sp_addlogin", "sp_addlinkedsrvlogin", "sp_setapprole")
	case 't':
		// Not TokenizeString or tokenize = 'porter'.
		return hasFoldPrefix(s, "token") && (len(s) == len("token") || s[len("token")]|0x20 < 'a' || s[len("token")]|0x20 > 'z' || hasFoldPrefix(s, "tokens"))
	}
	return false
}

// credentialFunctions take a password or key as a positional argument.
var credentialFunctions = []string{
	"mysql", "postgresql", "mongodb", "redis", "remote", "remoteSecure", "s3", "s3Cluster", "s3Queue", "gcs",
	"MaterializedMySQL", "MaterializedPostgreSQL",
	"azureBlobStorage", "openrowset", "opendatasource", "dblink", "dblink_connect", "external_query",
}

// lakeFunctions do too, and have variants such as icebergS3 and
// deltaLakeCluster.
var lakeFunctions = []string{"deltaLake", "iceberg", "hudi", "paimon"}

// credentialFunctionAt reports whether s starts with a call of one of
// credentialFunctions or lakeFunctions.
func credentialFunctionAt(s string) bool {
	switch s[0] | 0x20 {
	case 'a', 'd', 'e', 'g', 'h', 'i', 'm', 'o', 'p', 'r', 's':
	default:
		return false
	}
	if !isCall(s) {
		return false
	}
	end := wordEnd(s)
	for _, f := range credentialFunctions {
		if strings.EqualFold(s[:end], f) {
			return true
		}
	}
	return hasAnyFoldPrefix(s, lakeFunctions...)
}

// isCall reports whether the word s starts with is called. OPENROWSET(BULK
// 'path', ...) names a file, not a login, and does not count.
func isCall(s string) bool {
	end := wordEnd(s)
	args, call := strings.CutPrefix(strings.TrimLeft(s[end:min(len(s), end+16)], " \t\r\n'\""), "(")
	return call && !hasFoldPrefix(args, "BULK ")
}

func wordEnd(s string) int {
	end := 0
	for end < len(s) && isMaskWordByte(s[end]) {
		end++
	}
	return end
}

// pragmaKeyAt reports whether s starts with a PRAGMA that sets a key:
// SQLCipher's key, rekey and hexkey, DuckDB's add_parquet_key.
func pragmaKeyAt(s string) bool {
	if !hasFoldPrefix(s, "pragma") {
		return false
	}
	name := strings.TrimLeft(s[len("pragma"):], " \t\r\n")
	end := 0
	for end < len(name) && (isMaskWordByte(name[end]) || name[end] == '.') {
		end++
	}
	return end >= 3 && strings.EqualFold(name[end-3:end], "key")
}

func isConnect(w string) bool {
	return strings.EqualFold(w, "CONNECT") || strings.EqualFold(w, "CONN")
}

func hasAnyFoldPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if hasFoldPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func isMaskWordByte(c byte) bool {
	return c == '_' || c == '$' || c == '#' || c >= 0x80 || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
}

// mask scans SQL from its start and records which bytes of the
// excerpt sql[from:] to hide.
type mask struct {
	sql  string
	from int
	out  []byte // masked copy of sql[from:], nil until a byte is hidden

	crEndsLine bool // a lone carriage return ends a line comment

	// State of the current statement.
	armed      bool   // a credential was named
	identified bool   // IDENTIFIED was read
	escaped    bool   // a \' was read, so where strings end is not certain
	first      string // the first word
	last, prev string // the last two words or symbols
	depth      int
}

// suspectPairs holds two neighboring bytes of everything that can start a
// credential: cr for secret, credential and encryption_key. The pairs are ones that queries seldom contain. Bytes count
// modulo 32, which folds the case of letters.
var suspectPairs = func() (set [32 * 32]bool) {
	for _, p := range []string{
		"cr", "_k", "pi", "tk", "fi", "y_", "ys", "pa", "pw", "ym", "sp", "ok", "au", // credentialWordAt
		"my", "tg", "go", "di", "mo", "s3", "gc", "az", "op", "db", "xt", "ak", "eb", "ud", // functions
		"ag", "tt", "nn", ":/", // PRAGMA, ATTACH, CONNECT, URLs
	} {
		set[int(p[0]&31)<<5|int(p[1]&31)] = true
	}
	return set
}()

// maxSuspectOffset is the largest offset of a suspect pair in its word (_k in
// private_key).
const maxSuspectOffset = 7

// Suspect reports whether sql holds anything that Mask could act on. Nearly
// all SQL does not, and building an error message must stay cheap for it.
func Suspect(sql string) bool {
	i := 1
	// Four pairs per step: this runs for every error message.
	for ; i+3 < len(sql); i += 4 {
		s := sql[i-1 : i+4]
		a, b, c, d, e := uint(s[0]&31), uint(s[1]&31), uint(s[2]&31), uint(s[3]&31), uint(s[4]&31)
		if (suspectPairs[a<<5|b] || suspectPairs[b<<5|c] || suspectPairs[c<<5|d] || suspectPairs[d<<5|e]) && suspectNear(sql, i-1, i+3) {
			return true
		}
	}
	for ; i < len(sql); i++ {
		if suspectPairs[uint(sql[i-1]&31)<<5|uint(sql[i]&31)] && suspectNear(sql, i-1, i) {
			return true
		}
	}
	return false
}

// suspectNear reports whether a credential word has its suspect pair in
// sql[from:to].
func suspectNear(sql string, from, to int) bool {
	for j := max(0, from-maxSuspectOffset); j < to; j++ {
		if s := sql[j:]; credentialWordAt(s) || credentialFunctionAt(s) || hasAnyFoldPrefix(s, "pw", "pragma", "attach", "conn", "://") {
			return true
		}
	}
	return false
}

// Mask returns sql[from:to] with the credentials in it replaced by
// asterisks. It returns the slice itself, without allocating, when there are
// none.
func Mask(sql string, from, to int) string {
	if !Suspect(sql[:to]) {
		return sql[from:to]
	}
	return maskSuspect(sql, from, to)
}

func maskSuspect(sql string, from, to int) string {
	m := mask{sql: sql[:to], from: from}
	for i := 0; i < to; {
		i = m.step(i)
	}
	if loneCR(m.sql) {
		// Some dialects end a line comment at a lone carriage return, others
		// read on to the line feed. Hide what either reading finds.
		m = mask{sql: m.sql, from: from, out: m.out, crEndsLine: true}
		for i := 0; i < to; {
			i = m.step(i)
		}
	}
	m.maskURLs()
	if m.out == nil {
		return sql[from:to]
	}
	return string(m.out)
}

// loneCR reports whether sql has a carriage return without a line feed.
func loneCR(sql string) bool {
	for i := strings.IndexByte(sql, '\r'); i >= 0; {
		if i+1 == len(sql) || sql[i+1] != '\n' {
			return true
		}
		n := strings.IndexByte(sql[i+1:], '\r')
		if n < 0 {
			break
		}
		i += n + 1
	}
	return false
}

// hide masks sql[start:end], leaving white space alone.
func (m *mask) hide(start, end int) {
	start = max(start, m.from)
	if start >= end {
		return
	}
	if m.out == nil {
		m.out = []byte(m.sql[m.from:])
	}
	for i := start - m.from; i < end-m.from; i++ {
		if c := m.out[i]; c != '\n' && c != '\r' && c != '\t' && c != ' ' {
			m.out[i] = '*'
		}
	}
}

// step reads the token at i and returns where the next one starts.
func (m *mask) step(i int) int {
	sql := m.sql
	c := sql[i]
	switch {
	case c == '\'' || c == '"':
		return m.quoted(i)
	case c == '`':
		if n := strings.IndexByte(sql[i+1:], '`'); n >= 0 {
			m.push("`")
			return i + n + 2
		}
		return i + 1
	case c == '-' && strings.HasPrefix(sql[i:], "--"):
		return m.comment(i, "\n")
	case c == '/' && strings.HasPrefix(sql[i:], "/*"):
		return m.comment(i, "*/")
	case isMaskWordByte(c):
		end := i + 1
		for end < len(sql) && isMaskWordByte(sql[end]) {
			end++
		}
		m.word(i, end)
		return end
	case c == ';' && m.depth <= 0:
		*m = mask{sql: m.sql, from: m.from, out: m.out, crEndsLine: m.crEndsLine}
	case c == '(':
		m.depth++
		m.push("(")
	case c == ')':
		m.depth--
		m.push(")")
	case c == '=':
		m.push("=")
	case c == ',':
		m.push(",")
	case c == '/':
		m.push("/")
	}
	return i + 1
}

func (m *mask) push(s string) { m.prev, m.last = m.last, s }

// quoted reads the string or quoted name at i. A string that names a
// credential itself ('host=h password=x') is hidden from there on.
func (m *mask) quoted(i int) int {
	sql, q := m.sql, m.sql[i]
	start, end := i+1, len(sql)
	next := end
	m.armed = m.armed || m.last == "/" && isConnect(m.first) // SQL*Plus: CONNECT u/"pw"
	for j := start; j < len(sql); j++ {
		if sql[j] == '\\' && j+1 < len(sql) && sql[j+1] == q {
			m.escaped = true
			j++
			continue
		}
		if !m.armed && isMaskWordByte(sql[j]) && (credentialWordAt(sql[j:]) || pragmaKeyAt(sql[j:]) || !isMaskWordByte(sql[j-1]) && credentialFunctionAt(sql[j:])) {
			m.armed = true
			start = j
			for start < len(sql) && isMaskWordByte(sql[start]) {
				start++
			}
		}
		if sql[j] == q {
			if j+1 < len(sql) && sql[j+1] == q {
				j++
				continue
			}
			end, next = j, j+1
			break
		}
	}
	if m.armed {
		m.hide(start, end)
	}
	m.push("'")
	return next
}

// comment reads the comment at i. One that names a credential, such as a
// statement that was commented out, is hidden after the name.
func (m *mask) comment(i int, closer string) int {
	end := len(m.sql)
	next := end
	if n := strings.Index(m.sql[i+2:], closer); n >= 0 {
		end = i + 2 + n
		next = end + len(closer)
	}
	if m.crEndsLine && closer == "\n" {
		if n := strings.IndexByte(m.sql[i:end], '\r'); n >= 0 {
			end = i + n
			next = end + 1
		}
	}
	for j := i; j < end; j++ {
		if isMaskWordByte(m.sql[j]) && credentialWordAt(m.sql[j:]) {
			for j < end && isMaskWordByte(m.sql[j]) {
				j++
			}
			m.hide(j, end)
			break
		}
	}
	return next
}

// word reads the bare word sql[start:end].
func (m *mask) word(start, end int) {
	sql, w := m.sql, m.sql[start:end]
	names := false
	for j := range len(w) {
		if credentialWordAt(sql[start+j:]) {
			names = true
			break
		}
	}
	names = names || !m.armed && (credentialFunctionAt(sql[start:]) || pragmaKeyAt(sql[start:]) || strings.EqualFold(w, "pw") ||
		strings.EqualFold(w, "KEY") && strings.EqualFold(m.first, "ATTACH")) // SQLite's ATTACH f AS n KEY 'pw'
	switch {
	case m.last == "/" && isConnect(m.first):
		m.hide(start, end)
	case names:
		m.armed = true
		m.identified = m.identified || strings.EqualFold(w, "IDENTIFIED")
	case m.armed && m.bareCredential(start, end):
		m.hide(start, end)
	}
	if m.first == "" {
		m.first = w
	}
	m.push(w)
}

// bareCredential reports whether the bare word sql[start:end] of a statement
// that names a credential can be the credential: Oracle's IDENTIFIED BY pw
// REPLACE old, a value after =, or one that lost a quote.
func (m *mask) bareCredential(start, end int) bool {
	switch w := m.sql[start:end]; {
	case m.escaped,
		end < len(m.sql) && (m.sql[end] == '\'' || m.sql[end] == '"'),
		start > 0 && (m.sql[start-1] == '\'' || m.sql[start-1] == '"'),
		w[0] == '$' && strings.Trim(w[1:], "0123456789") != "": // half a dollar quote
		return true
	case m.identified:
		return strings.EqualFold(m.last, "BY") && !strings.EqualFold(w, "VALUES") && !strings.EqualFold(w, "PASSWORD") ||
			strings.EqualFold(m.last, "REPLACE") || m.last == "," || strings.EqualFold(m.last, "SET") || strings.EqualFold(m.last, "IDENTIFIED") && !isIdentifiedClause(w)
	case m.last == "=":
		return true
	case strings.EqualFold(m.first, "CREATE"), strings.EqualFold(m.first, "ALTER"):
		// PASSWORD pw, without the quotes it needs.
		return hasFoldPrefix(m.last, "PASSW") || strings.EqualFold(m.last, "SECRET")
	}
	return false
}

// isIdentifiedClause reports whether w continues IDENTIFIED.
func isIdentifiedClause(w string) bool {
	for _, k := range []string{"BY", "WITH", "VIA", "AS", "EXTERNALLY", "GLOBALLY", "USING"} {
		if strings.EqualFold(w, k) {
			return true
		}
	}
	return false
}

// maskURLs hides the password of a URL such as mysql://user:pw@host/db and the
// signature or token in its query, as in https://host/file?sig=x.
func (m *mask) maskURLs() {
	for i := m.from; ; {
		n := strings.Index(m.sql[i:], "://")
		if n < 0 {
			return
		}
		i += n + len("://")
		end := i
		for end < len(m.sql) && !strings.ContainsRune("/?'\"` \t\r\n", rune(m.sql[end])) {
			end++
		}
		at := strings.LastIndexByte(m.sql[i:end], '@')
		if at < 0 {
			at = end - i // cut off before the @, or a host and port
		}
		if colon := strings.IndexByte(m.sql[i:i+at], ':'); colon >= 0 {
			if pw := m.sql[i+colon+1 : i+at]; i+at < end || strings.Trim(pw, "0123456789") != "" {
				m.hide(i+colon+1, i+at)
			}
		}
		i = end
		for i < len(m.sql) && !strings.ContainsRune("'\"` \t\r\n", rune(m.sql[i])) {
			i++
		}
		if query := strings.IndexByte(m.sql[end:i], '?'); query >= 0 {
			m.maskQuery(end+query+1, i)
		}
	}
}

// maskQuery hides the secret values of the URL query sql[start:end].
func (m *mask) maskQuery(start, end int) {
	for start < end {
		stop := end
		if n := strings.IndexByte(m.sql[start:end], '&'); n >= 0 {
			stop = start + n
		}
		if name, _, ok := strings.Cut(m.sql[start:stop], "="); ok && secretParameter(name) {
			m.hide(start+len(name)+1, stop)
		}
		start = stop + 1
	}
}

// secretParameter reports whether a URL parameter grants access: Azure's sig,
// X-Amz-Signature, X-Goog-Credential, access_token, api_key.
func secretParameter(name string) bool {
	name = strings.ToLower(name)
	if name == "sig" || name == "key" {
		return true
	}
	for _, part := range []string{"signature", "token", "credential", "secret", "passw", "pwd", "api_key", "apikey", "access_key"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}
