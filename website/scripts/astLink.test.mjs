import { test } from 'node:test';
import assert from 'node:assert/strict';
import sample from '../src/generated/sample-ast.json' with { type: 'json' };
import { nodeRange, pathAt, wordAt } from '../src/components/playground/astLink.ts';

const at = (sql, line, column) => {
  const range = wordAt(sql, line, column);
  return range && sql.slice(range.from, range.to);
};

test('wordAt returns the whole word, name, string or operator at a position', () => {
  const sql = "SELECT u.id, `a b`.c, 'it''s', t.*\nWHERE x >= 10;";
  assert.equal(at(sql, 1, 1), 'SELECT');
  assert.equal(at(sql, 1, 8), 'u.id');
  assert.equal(at(sql, 1, 14), '`a b`.c');
  assert.equal(at(sql, 1, 23), "'it''s'");
  assert.equal(at(sql, 1, 32), 't.*');
  assert.equal(at(sql, 2, 9), '>=');
  assert.equal(at(sql, 2, 14), ';');
});

test('wordAt counts columns in bytes, as the parser does', () => {
  // The parser reports foo at column 22 and bar at column 27 here.
  const sql = "SELECT 'héllo😀', foo, bar FROM t";
  assert.equal(at(sql, 1, 22), 'foo');
  assert.equal(at(sql, 1, 27), 'bar');
});

test('wordAt is null outside the SQL and on a space', () => {
  assert.equal(wordAt('SELECT 1', 0, 1), null);
  assert.equal(wordAt('SELECT 1', 1, 0), null);
  assert.equal(wordAt('SELECT 1', 1, 7), null);
  assert.equal(wordAt('SELECT 1', 1, 99), null);
  assert.equal(wordAt('SELECT 1', 5, 1), null);
});

test('real parser positions link nodes to their words and back', () => {
  const { sql, ast } = sample;
  const column = ast.Statements[0].Columns[0];
  const range = nodeRange(column, sql);
  assert.equal(sql.slice(range.from, range.to), 'u.name');
  assert.equal(pathAt(ast, sql, range.from + 1), '/Statements/0/Columns/0');
  assert.equal(pathAt(ast, sql, 0), '/Statements/0');
  assert.equal(nodeRange({ node_type: 'TableReference' }, sql), null);
});
