import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MOVE, spring } from '../src/lib/motion.ts';

const close = (a, b, slack = 1e-9) => assert.ok(Math.abs(a - b) < slack, `${a} is not ${b}`);

test('the spring starts at rest, arrives in MOVE seconds and never overshoots', () => {
  let last = 100;
  for (let t = 0; t <= MOVE; t += 0.005) {
    const { offset } = spring({ offset: 100, velocity: 0 }, t);
    assert.ok(offset >= 0 && offset <= last);
    last = offset;
  }
  close(spring({ offset: 100, velocity: 0 }, 0).velocity, 0);
  assert.ok(spring({ offset: 100, velocity: 0 }, MOVE).offset < 1);
});

test('small steps and one long step end in the same place, whatever the frame rate', () => {
  const start = { offset: 40, velocity: -300 };
  let stepped = start;
  for (let i = 0; i < 24; i++) stepped = spring(stepped, 0.01);
  const jumped = spring(start, 0.24);
  close(stepped.offset, jumped.offset);
  close(stepped.velocity, jumped.velocity);
});

test('following a page that moves at a steady speed, it stops without passing the page', () => {
  let state = { offset: 0, velocity: 0 };
  // The page moves 10 per frame; the offset is measured from the page.
  for (let i = 0; i < 60; i++) state = spring({ ...state, offset: state.offset - 10 }, 1 / 60, 24);
  for (let i = 0; i < 60; i++) {
    state = spring(state, 1 / 60, 24);
    assert.ok(state.offset <= 1e-9);
  }
});
