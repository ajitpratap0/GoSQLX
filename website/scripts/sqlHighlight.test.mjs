// Unit tests for the homepage SQL colouring (src/lib/sql-highlight.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { highlightSql } from '../src/lib/sql-highlight.ts';

test('segments always join back to the input', () => {
  for (const sql of ["SELECT `a`, 'it''s' FROM t WHERE x = 1.5", '', 'not sql at all', "'unterminated"]) {
    assert.equal(highlightSql(sql).map((s) => s.text).join(''), sql);
  }
});

test('keywords, strings, numbers and calls get their own colour', () => {
  const cls = Object.fromEntries(highlightSql("SELECT COUNT(id) FROM t WHERE a = 'FROM' LIMIT 20").map((s) => [s.text, s.cls]));
  assert.equal(cls.SELECT, 'text-accent');
  assert.equal(cls.COUNT, 'text-accent-warm');
  assert.equal(cls["'FROM'"], 'text-ok');
  assert.equal(cls['20'], 'text-cyan');
});
