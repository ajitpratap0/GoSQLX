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

package security

import "strings"

// funcRule describes a function whose call is a finding in its own right.
type funcRule struct {
	pattern  PatternType
	severity Severity
	risk     string
	// errBased limits the rule to calls whose arguments embed a subquery or
	// build a string: EXTRACTVALUE(xml, '/a') is ordinary, while
	// EXTRACTVALUE(1, CONCAT(0x7e, (SELECT ...))) leaks data through an error.
	errBased bool
}

const (
	fileAccess   = "File system access"
	cmdExec      = "Command execution"
	netAccess    = "Network access"
	errExtract   = "Error-based data extraction"
	timeDelayRsk = "Time-based blind SQL injection, DoS"
)

// funcRules is the per-dialect table of dangerous functions, keyed by the
// lower-cased unqualified name. The older names (SLEEP, LOAD_FILE, xp_cmdshell,
// UTL_HTTP, ...) are matched by the pattern tables; these are the additions.
// Read-only after package init; safe for concurrent use.
var funcRules = map[string]funcRule{
	// PostgreSQL
	"pg_read_file":        {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"pg_read_binary_file": {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"pg_ls_dir":           {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"pg_stat_file":        {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"pg_logdir_ls":        {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"lo_import":           {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"lo_export":           {PatternOutOfBand, SeverityCritical, fileAccess, false},
	// MySQL / MariaDB
	"sys_exec":     {PatternOutOfBand, SeverityCritical, cmdExec, false},
	"sys_eval":     {PatternOutOfBand, SeverityCritical, cmdExec, false},
	"extractvalue": {PatternDangerousFunc, SeverityHigh, errExtract, true},
	"updatexml":    {PatternDangerousFunc, SeverityHigh, errExtract, true},
	// SQLite
	"load_extension": {PatternOutOfBand, SeverityCritical, "Native code loading", false},
	"readfile":       {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"writefile":      {PatternOutOfBand, SeverityCritical, fileAccess, false},
	// SQL Server
	"xp_dirtree":     {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"xp_fileexist":   {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"xp_regread":     {PatternOutOfBand, SeverityCritical, "Registry access", false},
	"xp_regwrite":    {PatternOutOfBand, SeverityCritical, "Registry access", false},
	"xp_subdirs":     {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"sp_oamethod":    {PatternOutOfBand, SeverityCritical, "OLE automation", false},
	"sp_makewebtask": {PatternOutOfBand, SeverityCritical, fileAccess, false},
	// Oracle
	"utl_file":        {PatternOutOfBand, SeverityCritical, fileAccess, false},
	"utl_inaddr":      {PatternOutOfBand, SeverityCritical, netAccess, false},
	"utl_smtp":        {PatternOutOfBand, SeverityCritical, netAccess, false},
	"utl_tcp":         {PatternOutOfBand, SeverityCritical, netAccess, false},
	"dbms_java":       {PatternOutOfBand, SeverityCritical, cmdExec, false},
	"receive_message": {PatternTimeBased, SeverityHigh, timeDelayRsk, false},
	// Snowflake
	"system$wait": {PatternTimeBased, SeverityHigh, timeDelayRsk, false},
}

// funcRuleFor looks up the rule for a possibly qualified function name.
func funcRuleFor(name string) (funcRule, bool) {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return lookupFold(funcRules, name)
}

// blindOuter functions turn one character of a subquery result into a value a
// boolean test can read: ASCII(SUBSTRING((SELECT password ...), 1, 1)) > 64.
var blindOuter = map[string]bool{"ascii": true, "ord": true, "unicode": true}

// tableFuncNames are the ClickHouse table functions that reach files, URLs,
// object stores, other servers or programs.
var tableFuncNames = map[string]bool{
	"url": true, "urlcluster": true, "file": true, "filecluster": true, "remote": true,
	"remotesecure": true, "s3": true, "s3cluster": true, "gcs": true, "azureblobstorage": true,
	"hdfs": true, "hdfscluster": true, "jdbc": true, "odbc": true, "mysql": true,
	"postgresql": true, "mongodb": true, "redis": true, "sqlite": true, "executable": true,
}

// literalFixedFuncs are the table functions whose first argument names a remote
// endpoint. With a literal there the endpoint is fixed by the query author and
// is not injected. file, sqlite and executable stay findings: a literal path or
// program is still a local file read or command execution.
var literalFixedFuncs = map[string]bool{
	"url": true, "urlcluster": true, "remote": true, "remotesecure": true, "s3": true,
	"s3cluster": true, "gcs": true, "azureblobstorage": true, "hdfs": true,
	"hdfscluster": true, "mysql": true, "postgresql": true, "mongodb": true,
	"redis": true, "jdbc": true, "odbc": true,
}

// callEnd returns the index of the parenthesis that closes the one at token
// open, or -1.
func (t *textScan) callEnd(open int) int {
	depth := 0
	for k := open; k < len(t.l.toks); k++ {
		if t.l.punct(t.sql, k, '(') {
			depth++
		} else if t.l.punct(t.sql, k, ')') {
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

// argsEmbedSubquery reports whether tokens (open, end) contain a parenthesized
// SELECT, or build a string with CONCAT, CHAR or ||.
func (t *textScan) argsEmbedSubquery(open, end int, concat bool) bool {
	l, s := t.l, t.sql
	for k := open + 1; k < end; k++ {
		if l.word(k, kwSelect) && l.punct(s, k-1, '(') {
			return true
		}
		if !concat {
			continue
		}
		if l.op(s, k, "||") {
			return true
		}
		if l.toks[k].kind == tkWord && l.punct(s, k+1, '(') {
			switch strings.ToLower(s[l.toks[k].start:l.toks[k].end]) {
			case "concat", "concat_ws", "char", "chr", "group_concat":
				return true
			}
		}
	}
	return false
}

// findFunctions applies the function tables and the table-function and blind
// extraction checks to every call in the text.
func (t *textScan) findFunctions() {
	l, s := t.l, t.sql
	for i := 0; i+1 < len(l.toks); i++ {
		tk := l.toks[i]
		if tk.kind != tkWord || !l.punct(s, i+1, '(') {
			continue
		}
		name := s[tk.start:tk.end]
		if rule, ok := lookupFold(funcRules, name); ok {
			end := t.callEnd(i + 1)
			if !rule.errBased || end > 0 && t.argsEmbedSubquery(i+1, end, true) {
				t.sink.add(int(tk.start), rule.severity, rule.pattern, "fn"+strings.ToLower(name),
					"Dangerous function detected: "+name, rule.risk, "Block dangerous functions or use an allowlist")
			}
		}
		if ok, _ := lookupFold(blindOuter, name); ok {
			end := t.callEnd(i + 1)
			if end > 0 && end+1 < len(l.toks) && l.toks[end+1].kind == tkOp && comparisonOps[s[l.toks[end+1].start:l.toks[end+1].end]] &&
				t.argsEmbedSubquery(i+1, end, false) {
				t.sink.add(int(tk.start), SeverityHigh, PatternBooleanBased, "blind",
					"Blind extraction: a character of a subquery result is compared ("+name+")",
					"Boolean-based blind SQL injection reads data one character at a time",
					"Use parameterized queries and review the subquery")
			}
		}
		if ok, _ := lookupFold(tableFuncNames, name); ok && i > 0 && (l.word(i-1, kwFrom) || l.word(i-1, kwJoin)) {
			if lit, _ := lookupFold(literalFixedFuncs, name); !lit || !t.firstArgLiteral(i+1) {
				t.sink.add(int(tk.start), SeverityCritical, PatternOutOfBand, "tablefn"+strings.ToLower(name),
					"Out-of-band table function with a non-literal argument: "+name,
					"Out-of-band data exfiltration or command execution",
					"Block table functions that reach files, URLs or other servers, or use an allowlist")
			}
		}
	}
}

// firstArgLiteral reports whether the first argument of the call that opens at
// token open is a single string literal, which fixes the location the call
// reaches. A concatenation, parameter or column makes the location dynamic.
func (t *textScan) firstArgLiteral(open int) bool {
	l, s := t.l, t.sql
	j := open + 1
	if j >= len(l.toks) || l.toks[j].kind != tkStr {
		return false
	}
	return l.punct(s, j+1, ',') || l.punct(s, j+1, ')')
}
