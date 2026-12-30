// Unit tests for the compare page's feature matrix (src/app/compare/matrix.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NOT_ASSESSED, differing, tally } from '../src/app/compare/matrix.ts';

const row = (feature, ...values) => ({ feature, values });
const groups = [
  { title: 'A', rows: [row('same', true, true, false), row('text', 'Yes (30 rules)', true, NOT_ASSESSED)] },
  { title: 'B', rows: [row('unknown', true, NOT_ASSESSED, true)] },
  { title: 'C', rows: [row('match', 'Go', 'Go', 'Go')] },
  { title: 'D', rows: [row('unknown for both', NOT_ASSESSED, NOT_ASSESSED, NOT_ASSESSED)] },
];

test('counts matching, differing and unassessed rows for one library', () => {
  assert.deepEqual(tally(groups, 0), { same: 2, differ: 1, unknown: 2 });
  assert.deepEqual(tally(groups, 1), { same: 2, differ: 1, unknown: 2 });
});

test('hiding matches leaves exactly the differing and unassessed rows', () => {
  for (const library of [0, 1]) {
    const { differ, unknown } = tally(groups, library);
    assert.equal(differing(groups, library).flatMap((g) => g.rows).length, differ + unknown);
  }
  assert.deepEqual(differing(groups, 0).map((g) => g.title), ['A', 'B', 'D']);
});
