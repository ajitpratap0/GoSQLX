import { test } from 'node:test';
import assert from 'node:assert/strict';
import sample from '../src/generated/sample-ast.json' with { type: 'json' };
import { EditorState } from '@codemirror/state';
import { linkedRange, linkTransaction, revealTransaction } from '../src/components/playground/editorLink.ts';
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

test('columns restart on each line after multibyte text', () => {
  const sql = "SELECT 'é😀'\nFROM tâble, ünit\nWHERE x = 1";
  assert.equal(at(sql, 2, 1), 'FROM');
  assert.equal(at(sql, 3, 7), 'x');
  // "FROM tâble, " is 12 characters and 13 bytes.
  assert.equal(wordAt(sql, 2, 14).from, sql.indexOf('ünit'));
});

test('pathAt prefers the child when parent and child share a position', () => {
  const Pos = { Line: 1, Column: 1 };
  assert.equal(pathAt({ Where: { Pos, Left: { Pos } } }, 'a = 1', 0), '/Where/Left');
});

test('pathAt is null when no node is at the offset', () => {
  const { sql, ast } = sample;
  assert.equal(pathAt(ast, sql, sql.length + 5), null);
  assert.equal(pathAt({}, 'SELECT 1', 0), null);
});

const linked = (state) => {
  const ranges = [];
  state.field(linkedRange()).between(0, state.doc.length, (from, to) => {
    ranges.push([from, to]);
  });
  return ranges;
};

test('linkTransaction marks a range and clears it for a range outside the text', () => {
  let state = EditorState.create({ doc: 'SELECT a', extensions: linkedRange() });
  const link = (range) => {
    state = state.update(linkTransaction(state, range)).state;
    return linked(state);
  };
  assert.deepEqual(link({ from: 7, to: 8 }), [[7, 8]]);
  assert.deepEqual(link({ from: 7, to: 9 }), []);
  assert.deepEqual(link({ from: 0, to: 6 }), [[0, 6]]);
  assert.deepEqual(link({ from: 3, to: 3 }), []);
  assert.deepEqual(link(null), []);
});

test('revealTransaction keeps the cursor inside the text', () => {
  const state = EditorState.create({ doc: 'SELECT a\nFROM t' });
  const head = (line, column) => state.update(revealTransaction(state, line, column)).state.selection.main.head;
  assert.equal(head(2, 6), 14);
  assert.equal(head(1, 99), 8);
  assert.equal(head(99, 1), 9);
  assert.equal(head(0, 0), 0);
});
