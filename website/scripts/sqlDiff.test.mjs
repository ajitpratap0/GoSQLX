// Unit tests for the homepage translation demo (src/lib/sql-diff.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import demos from '../src/generated/home-demos.json' with { type: 'json' };
import { diffWords } from '../src/lib/sql-diff.ts';

const { transpile } = demos;
const unique = (a, b) => diffWords(a, b).flat().filter((w) => w.unique).map((w) => w.text);
const text = (sql) => diffWords(sql, '').flat().map((w) => (w.spaced ? ' ' : '') + w.text).join('');

test('every translation is shown word for word', () => {
  for (const [dialect, sql] of Object.entries(transpile.outputs)) assert.equal(text(sql), sql, dialect);
  assert.equal(text(transpile.sql), transpile.sql);
});

test('marks only what the translation changed', () => {
  assert.deepEqual(unique(transpile.outputs.sqlserver, transpile.sql), ['TOP', 'COALESCE']);
  assert.deepEqual(unique(transpile.sql, transpile.outputs.sqlserver), ['IFNULL', 'LIMIT']);
  assert.deepEqual(unique(transpile.outputs.mysql, transpile.sql), []);
});

test('word keys are unique, so React and Motion can track each word', () => {
  for (const sql of Object.values(transpile.outputs)) {
    const keys = diffWords(sql, '').flat().map((w) => w.key);
    assert.equal(new Set(keys).size, keys.length);
  }
});
