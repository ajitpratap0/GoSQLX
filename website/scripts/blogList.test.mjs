import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openingCode } from '../src/lib/opening-code.ts';
import { rankRelated } from '../src/lib/related-articles.ts';

const fence = (lang, ...lines) => ['```' + lang, ...lines, '```', ''].join('\n');
const numbered = (n) => Array.from({ length: n }, (_, i) => `line${i + 1}`);

test('openingCode: nothing to show without real code', () => {
  assert.equal(openingCode('Only prose.'), null);
  assert.equal(openingCode(fence('text', ...numbered(8))), null);
  assert.equal(openingCode(fence('go', '')), null);
});

test('openingCode: first block of 6 lines wins, else the longest; at most 14 lines', () => {
  const short = fence('bash', 'one', 'two');
  assert.deepEqual(openingCode(short + fence('sql', ...numbered(6)) + fence('go', ...numbered(9))), {
    lang: 'sql',
    code: numbered(6).join('\n'),
  });
  assert.equal(openingCode(short + fence('sql', 'a', 'b', 'c')).lang, 'sql');
  assert.equal(openingCode(fence('go', ...numbered(30))).code, numbered(14).join('\n'));
});

test('openingCode: a fence may carry more than its language', () => {
  assert.equal(openingCode(fence('sql {1}', ...numbered(6)) + 'Prose.\n\n' + fence('go', 'x')).code, numbered(6).join('\n'));
});

test('openingCode: a Go program shows the body of main, dedented', () => {
  const src = fence('go', 'package main', '', 'import "fmt"', '', 'func main() {', '\tif ok {', '\t\tfmt.Println()', '\t}', '}');
  assert.equal(openingCode(src).code, 'if ok {\n\tfmt.Println()\n}');
});

test('openingCode: a Go file without main starts after its imports, if any', () => {
  const body = ['func Do(', '\tsql string,', ') error {', '\treturn nil', '}'];
  const code = (...head) => openingCode(fence('go', ...head, ...body)).code;
  assert.equal(code('package gate', '', 'import (', '\t"fmt"', ')', ''), body.join('\n'));
  assert.equal(code('package gate', '', 'import "fmt"', ''), body.join('\n'));
  assert.equal(code('package gate', ''), body.join('\n'));
});

test('openingCode: an unfinished main keeps every line after the imports', () => {
  assert.equal(openingCode(fence('go', 'package main', '', 'func main() {', '\ta()', '\tb()')).code, 'func main() {\n\ta()\n\tb()');
});

test('rankRelated: rare shared tags first, ties in the given order', () => {
  const list = [
    { slug: 'self', tags: ['go', 'ci'] },
    { slug: 'new', tags: ['go'] },
    { slug: 'none', tags: ['sql'] },
    { slug: 'ci', tags: ['ci'] },
    { slug: 'old', tags: ['go'] },
  ];
  assert.deepEqual(rankRelated(list, 'self').map((a) => a.slug), ['ci', 'new', 'old', 'none']);
  assert.deepEqual(rankRelated(list, 'missing').map((a) => a.slug), list.map((a) => a.slug));
});

test('the list mark follows the scroll and is halfway when the active row changes', async () => {
  const { markPath, rowAt } = await import('../src/lib/list-track.ts');
  const track = { bottoms: [100, 300, 400], travel: 800, maxScroll: 1000 };
  assert.deepEqual([0, 199, 201, 599, 601, 1000].map((y) => rowAt(track, y)), [0, 0, 1, 1, 2, 2]);
  const path = markPath(track);
  assert.deepEqual(path.map((k) => k.transform.match(/[\d.]+/)[0]), ['0', '0', '100', '100', '300', '300']);
  assert.ok(path.every((k, i) => k.offset >= 0 && k.offset <= 1 && (i === 0 || k.offset >= path[i - 1].offset)));
  assert.equal((path[1].offset + path[2].offset) / 2, 0.2);
  assert.equal(rowAt({ bottoms: [100, 200], travel: -50, maxScroll: 0 }, 0), 0);
});
