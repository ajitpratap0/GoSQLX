import { test } from 'node:test';
import assert from 'node:assert/strict';
import samples from '../src/generated/playground-sample.json' with { type: 'json' };
import { countBoard, headline, seriousOf } from '../src/components/playground/answerText.ts';
import { boardRows } from '../src/components/playground/boardRows.ts';
import { answerQuery, plainMessage } from '../src/components/playground/answers.ts';
import { EXAMPLES } from '../src/components/playground/examples.ts';

const sample = samples[0];
import { findingsOf, notesOf } from '../src/components/playground/findingList.ts';
import { fixCandidates, oneSlip } from '../src/components/playground/fixes.ts';
import { goString, goSnippet, TASKS } from '../src/components/playground/goSnippet.ts';
import { fromFragment, toFragment } from '../src/components/playground/share.ts';
import { compareSql, describeChange, hasComments } from '../src/components/playground/sqlChanges.ts';
import { factsOf, nodeAt, outline } from '../src/components/playground/treeRows.ts';

const say = (pieces) => pieces.map((p) => p.text).join('');
const changes = (a, b) => compareSql(a, b).changes.map(describeChange);

test('the built-in answers belong to the first example', () => {
  assert.equal(sample.sql, EXAMPLES[0].sql);
  assert.equal(sample.dialect, EXAMPLES[0].dialect);
  assert.equal(sample.us, null, 'a build-time duration must not be shown as the visitor\'s');
});

test('the headline says what the query touches, where it has to change and what is dangerous', () => {
  assert.equal(
    say(headline(sample, factsOf(sample.ast), countBoard(boardRows(sample.board, sample.dialect, factsOf(sample.ast).functions)))),
    'This MySQL query reads customers and orders. It has to change for four of the other seven databases. One serious security finding.',
  );
});

const doc = (...Statements) => ({ version: 1, node_type: 'AST', Statements });

test('facts tell reads from writes and leave out common table expressions', () => {
  const facts = factsOf(doc(
    { node_type: 'InsertStatement', TableName: 'b', With: { CTEs: [{ node_type: 'CommonTableExpr', Name: 'r', Statement: { From: [{ node_type: 'TableReference', Name: 'a' }] } }] }, Query: { From: [{ node_type: 'TableReference', Name: 'r' }] } },
    { node_type: 'DropStatement', Names: ['old'] },
  ));
  assert.deepEqual([facts.reads, facts.writes, facts.drops, facts.statements], [['a'], ['b'], ['old'], 2]);
  assert.match(say(headline({ dialect: 'generic', analysis: null }, facts, null)), /^These two SQL statements read a, change b and drop old\.$/);
  assert.match(say(headline({ dialect: 'generic', analysis: null }, facts, { same: 7, changed: 1, check: 0, none: 0 })), /They have to change for one of the eight databases\.$/);
});

test('board counts read well at the edges', () => {
  const facts = factsOf(doc({ node_type: 'SelectStatement' }));
  const line = (counts, dialect = 'mysql') => say(headline({ dialect, analysis: null }, facts, counts));
  assert.match(line({ same: 7, changed: 0, check: 0, none: 0 }), /Nothing has to change for the other seven databases\.$/);
  assert.match(line({ same: 8, changed: 0, check: 0, none: 0 }, 'generic'), /Nothing has to change for any of the eight databases\.$/);
  assert.match(line({ same: 0, changed: 0, check: 0, none: 7 }), /It can't be converted for any of the other seven databases\.$/);
  assert.match(line({ same: 0, changed: 1, check: 0, none: 6 }), /change for one of the other seven databases and can't be converted for six\.$/);
  assert.match(line({ same: 1, changed: 2, check: 3, none: 1 }), /It has to change for two of the other seven databases, may have to for three and can't be converted for one\.$/);
});

test('several statements alone are a note, next to an injection they are serious', () => {
  const stacked = { severity: 'CRITICAL', pattern: 'STACKED_QUERY', description: 'x' };
  assert.equal(seriousOf([stacked]).length, 0);
  assert.equal(seriousOf([stacked, { severity: 'HIGH', pattern: 'TAUTOLOGY', description: 'y' }]).length, 2);
});

test('compareSql ignores case and dropped quotes, and joins changes that are close', () => {
  assert.deepEqual(changes('select `a` from t', 'SELECT a FROM t'), []);
  assert.deepEqual(changes('SELECT IFNULL(a, 1) FROM t', 'SELECT COALESCE(a, 1) FROM t'), ['IFNULL → COALESCE']);
  assert.deepEqual(changes('ORDER BY a', 'ORDER BY a NULLS LAST'), ['adds NULLS LAST']);
  assert.deepEqual(changes('LIMIT 10 OFFSET 20', 'OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY'), ['LIMIT 10 OFFSET 20 → OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY']);
  assert.deepEqual(changes('SELECT `Order` FROM t WHERE a = "bob"', 'SELECT "Order" FROM t WHERE a = \'bob\''), ['`Order` → "Order"', '"bob" → \'bob\'']);
  assert.deepEqual(changes("SELECT 'a'", "SELECT 'b'"), ["'a' → 'b'"]);
});

test('compareSql gives back the whole text', () => {
  const sql = "WITH a AS (\n  SELECT 'it''s' -- note\n)\nSELECT * FROM a";
  assert.equal(compareSql('SELECT 1', sql).words.map((w) => w.gap + w.text).join(''), sql);
  const long = 'SELECT a, '.repeat(1000);
  assert.equal(compareSql(long, long).words[0].text, long);
});

test('a misspelt keyword near the error gets a correction', () => {
  const span = { message: '', line: 2, column: 6, end_line: 2, end_column: 11 };
  const [first] = fixCandidates('select id\nform users', span, 'expected FROM, semicolon');
  assert.deepEqual([first.from, first.to, first.sql], ['form', 'from', 'select id\nfrom users']);
  for (const [a, b, slip] of [['FORM', 'FROM', true], ['SELCT', 'SELECT', true], ['WHERRE', 'WHERE', true], ['LIMIT', 'LIMIT', false], ['USERS', 'WHERE', false]]) assert.equal(oneSlip(a, b), slip, `${a} ${b}`);
});

test('answerQuery offers a correction only after checking it, and names dialects that accept the SQL', async () => {
  const span = { message: 'expected statement, got COMMA', line: 1, column: 9, end_line: 1, end_column: 10 };
  const api = {
    parseTimed: () => Promise.reject(new Error('parse: Error E2002 at line 1, column 9: expected statement, got COMMA\n\nHint: x')),
    lint: () => Promise.resolve({ parse_error_span: span }),
    validate: (sql, dialect) => (dialect === 'mysql' ? Promise.resolve({ valid: true }) : Promise.reject(new Error('invalid'))),
  };
  const { problem } = await answerQuery(api, 'LIMIT 20, 10', 'generic');
  assert.equal(problem.message, 'expected statement, found ","');
  assert.equal(problem.fix, null);
  assert.deepEqual(problem.validIn, ['mysql']);
  assert.equal(await answerQuery(api, 'x', 'generic', () => true), null);
});

test('plainMessage keeps the innermost reason', () => {
  assert.equal(plainMessage('gosqlx: syntax error: Error E2011 at line 3, column 2: bad CTE: Error E2002 at line 4, column 6: expected ) Hint: add it Help: https://x.dev'), 'expected )');
});

test('a link carries any SQL and survives damage', () => {
  const draft = { sql: "SELECT 'é😀' -- 100% + more\n&q=1", dialect: 'mysql' };
  assert.deepEqual(fromFragment(toFragment(draft), ['generic', 'mysql']), draft);
  assert.equal(fromFragment(toFragment(draft), ['generic']).dialect, 'generic');
  assert.equal(fromFragment('#q=%%%', []), null);
  assert.equal(fromFragment('#q=_w', []), null);
  assert.equal(fromFragment('', []), null);
});

test('Go code uses a raw string where Go allows one', () => {
  assert.equal(goString("SELECT 'a'\nFROM t"), "`SELECT 'a'\nFROM t`");
  assert.equal(goString('SELECT `a`\nFROM t'), '"SELECT `a`\\n" +\n\t\t"FROM t"');
  for (const { id } of TASKS) assert.match(goSnippet(id, 'SELECT 1', 'sqlserver', 'oracle'), /^package main\n/);
  assert.match(goSnippet('convert', 'SELECT 1', 'sqlserver', 'oracle'), /keywords\.DialectSQLServer, keywords\.DialectOracle/);
});

test('tree rows cover their whole SQL and are found from the cursor', () => {
  const rows = outline(sample.ast, sample.sql);
  const words = (path) => {
    const { range } = rows.find((r) => r.path === path);
    return sample.sql.slice(range.from, range.to);
  };
  assert.equal(words('Statements[0].Where'), "o.status = 'paid' or 1 = 1");
  assert.equal(words('Statements[0].Where.Right'), '1 = 1');
  assert.equal(words('Statements[0].Columns[1].Expr'), "ifnull(c.city, 'unknown')");
  assert.equal(rows[nodeAt(rows, sample.sql.indexOf('c.city') + 1)].detail, 'c.city');
  assert.equal(nodeAt(rows, sample.sql.length + 9), -1);
  assert.equal(rows[0].size, rows.length - 1);
});

test('a rule that fires often is one finding, and injections are underlined whole', () => {
  const findings = findingsOf(sample);
  assert.deepEqual(findings.map((f) => f.kind), ['Security', 'Lint', 'Speed']);
  assert.equal(findings[1].places.length, 14);
  const { marks } = notesOf(sample, findings, outline(sample.ast, sample.sql));
  assert.deepEqual(marks.map((m) => sample.sql.slice(m.from, m.to)), ['1 = 1']);
});

test('the same advice about several names is one finding', () => {
  const analysis = { optimization: { suggestions: ['a', 'b', 'c'].map((n) => ({ severity: 'info', message: `Alias "${n}" is unused` })) } };
  assert.deepEqual(findingsOf({ analysis, lint: null }).map((f) => [f.title, f.detail]), [['Alias "a" is unused', 'And 2 more like it']]);
});

test('a function passed through unchanged is flagged where the dialect may lack it', () => {
  const to = Object.fromEntries(['postgresql', 'mysql', 'mariadb', 'sqlserver', 'oracle', 'sqlite', 'snowflake', 'clickhouse'].map((d) => [d, { sql: 'SELECT IF(a, 1, 2), COUNT(*), IFNULL(b, 0) FROM t', reason: null }]));
  const rows = boardRows({ baseline: to.mysql.sql, to }, 'mysql', ['COUNT', 'IF', 'IFNULL']);
  const status = Object.fromEntries(rows.map((r) => [r.dialect, r.status + r.unsure]));
  assert.equal(status.mysql, 'source');
  assert.equal(status.mariadb, 'same');
  assert.equal(status.sqlite, 'checkIF');
  assert.equal(status.postgresql, 'checkIF,IFNULL');
});

test('extra commas and doubled equals signs get a correction', () => {
  const at = (column) => ({ message: '', line: 1, column, end_line: 1, end_column: column });
  assert.equal(fixCandidates('SELECT name, FROM users', at(14), '')[0].sql, 'SELECT name FROM users');
  const [fix] = fixCandidates("SELECT a FROM t WHERE a == 'b'", at(25), '');
  assert.deepEqual([fix.label, fix.sql], ['Change == to =', "SELECT a FROM t WHERE a = 'b'"]);
});

test('comments are found outside strings only', () => {
  assert.equal(hasComments("SELECT '-- no' FROM t"), false);
  assert.equal(hasComments('SELECT 1 /* yes */'), true);
});

test('a very long word does not slow the board down', () => {
  const sql = `SELECT ${'a'.repeat(200_000)} FROM t`;
  const to = Object.fromEntries(['postgresql', 'mysql', 'mariadb', 'sqlserver', 'oracle', 'sqlite', 'snowflake', 'clickhouse'].map((d) => [d, { sql, reason: null }]));
  const start = performance.now();
  boardRows({ baseline: sql, to }, 'mysql', ['IF']);
  assert.ok(performance.now() - start < 2000);
});
