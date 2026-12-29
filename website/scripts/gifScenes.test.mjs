import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildTree, spanAt, wrapSql } from '../src/components/playground/gifScenes.ts';

const demos = JSON.parse(readFileSync(new URL('../src/generated/home-demos.json', import.meta.url), 'utf8'));
const textOf = (sql, columns) => wrapSql(sql, columns).map((l) => sql.slice(l.start, l.end));

test('wrapSql keeps the lines, breaks long ones at spaces and loses nothing', () => {
  assert.deepEqual(textOf('SELECT 1\n\nFROM t', 20), ['SELECT 1', '', 'FROM t']);
  assert.deepEqual(textOf('SELECT name FROM users', 12), ['SELECT name ', 'FROM users']);
  assert.deepEqual(textOf('abcdefghij', 4), ['abcd', 'efgh', 'ij']);
  assert.equal(textOf('SELECT a, b, c FROM a_long_table_name', 9).join(''), 'SELECT a, b, c FROM a_long_table_name');
});

test('buildTree lists the nodes of real parser output with their place in the SQL', () => {
  const { sql, ast } = demos.parse;
  const { rows, hidden } = buildTree(ast, sql);
  assert.equal(hidden, 0);
  assert.deepEqual(rows.map((r) => `${r.depth} ${r.field} ${r.type} ${r.detail}`.trim()), [
    '0  SelectStatement',
    '1 Columns Identifier name',
    '1 From TableReference users',
    '1 Where BinaryExpression >',
    '2 Left Identifier age',
    '2 Right LiteralValue 18',
  ]);
  assert.equal(sql.slice(rows[4].offset, rows[4].offset + 3), 'age');
  assert.equal(rows[2].offset, null);
});

test('buildTree drops the deepest nodes first and counts them', () => {
  const leaf = { node_type: 'Leaf' };
  const ast = { Statements: [{ node_type: 'Root', A: { node_type: 'Mid', X: leaf, Y: leaf }, B: { node_type: 'Mid' } }] };
  const { rows, hidden } = buildTree(ast, '', 4);
  assert.deepEqual(rows.map((r) => r.type), ['Root', 'Mid', 'Mid']);
  assert.equal(hidden, 2);
  assert.equal(buildTree(ast, '', 2).rows.length, 2);
  assert.deepEqual(buildTree({}, ''), { rows: [], hidden: 0 });
});

test('positions count bytes, so text before them may be any script', () => {
  const sql = "SELECT 1,\n'日本😀', x";
  const at = (Line, Column) => buildTree({ Statements: [{ node_type: 'N', Pos: { Line, Column } }] }, sql).rows[0].offset;
  assert.equal(at(2, 1 + new TextEncoder().encode("'日本😀', ").length), sql.indexOf('x'));
  assert.equal(at(3, 1), null);
  assert.equal(at(1, 99), null);
  assert.equal(at(1, 0), null);
});

test('spanAt finds the word that holds an offset', () => {
  const spans = [{ start: 0, end: 6, kind: 'keyword' }, { start: 7, end: 9, kind: 'identifier' }];
  assert.equal(spanAt(spans, 7), 1);
  assert.equal(spanAt(spans, 6), -1);
  assert.equal(spanAt(spans, null), -1);
});
