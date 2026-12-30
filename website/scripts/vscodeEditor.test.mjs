// Unit tests for the editor on the VS Code page (src/components/vscode/editor-text.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import demo from '../src/generated/vscode-demo.json' with { type: 'json' };
import { editorLines } from '../src/components/vscode/editor-text.ts';
import { highlightSql } from '../src/lib/sql-highlight.ts';

const states = [demo.typo, demo.fixed, demo.typing, demo.formatted, ...Object.values(demo.lint), ...demo.suggestions.map((s) => s.after)];

test('every state is shown letter for letter', () => {
  for (const { sql, problems } of states) {
    const lines = sql.split('\n');
    editorLines(sql, problems, highlightSql).forEach((words, row) => {
      for (const word of words) {
        assert.equal(word.pieces.map((p) => p.text).join(''), word.text);
        assert.equal(lines[row].slice(word.start, word.start + word.text.length), word.text);
      }
    });
  }
});

test('a problem marks exactly the text the server reported', () => {
  const marked = editorLines(demo.typo.sql, demo.typo.problems, highlightSql).flat().flatMap((w) => w.pieces).filter((p) => p.problem);
  assert.deepEqual(marked.map((p) => p.text), ['form']);
});

test('formatting keeps every word key, so each word can move to its new place', () => {
  const keys = (state) => editorLines(state.sql, state.problems, highlightSql).flat().map((w) => w.key).sort();
  assert.deepEqual(keys(demo.formatted), keys(demo.lint.full));
});

test('the data has what the page asks for by name', () => {
  assert.ok(demo.hovers.some((h) => h.word === 'where'));
  assert.deepEqual(Object.keys(demo.lint).sort(), ['core', 'full', 'off']);
});
