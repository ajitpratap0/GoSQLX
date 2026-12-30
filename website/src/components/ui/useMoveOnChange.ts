'use client';

import { useLayoutEffect, useRef, type RefObject } from 'react';
import { MOVE, SWAP, reducedMotion, spring, type Motion } from '@/lib/motion';

/** Frames per move. The browser fills in between them. */
const FRAMES = 16;

interface Item {
  el: HTMLElement;
  left: number;
  top: number;
  /** The move that is still running, if any. */
  move?: { x: Motion; y: Motion; started: number; animation: Animation };
}

const REST: Motion = { offset: 0, velocity: 0 };

/**
 * Moves elements to their new place after a render, instead of letting them
 * jump. A move that is interrupted keeps its speed and bends to the new place.
 *
 * Mark each element with `data-move="<stable id>"` and keep its React key the
 * same between renders. New ids fade in. With `fadeOut`, a copy of each element
 * that left fades out where it was; leave it off when others close up over the
 * gap, such as rows of a filtered list. The container must be positioned
 * (`relative`), and the elements must not be `display: inline`.
 */
export function useMoveOnChange(container: RefObject<HTMLElement | null>, version: unknown, { fadeOut = false } = {}) {
  const items = useRef<Map<string, Item> | null>(null);

  useLayoutEffect(() => {
    const root = container.current;
    if (!root) return;
    const before = items.current;
    const after = new Map<string, Item>();
    // Read everything first, then write, so the browser lays the page out once.
    for (const el of root.querySelectorAll<HTMLElement>('[data-move]')) {
      after.set(el.dataset.move ?? '', { el, left: el.offsetLeft, top: el.offsetTop });
    }
    items.current = after;
    if (!before || reducedMotion()) return;

    // The time of the frame on screen. Starting from it, an interrupted move misses no frame.
    const now = Number(document.timeline.currentTime);
    /** Where an element was drawn just before this render, relative to `left` and `top`. */
    const drawn = ({ move }: Item) => {
      const seconds = move ? (now - move.started) / 1000 : MOVE;
      return move && seconds < MOVE ? { x: spring(move.x, seconds), y: spring(move.y, seconds) } : { x: REST, y: REST };
    };

    for (const [id, item] of after) {
      const old = before.get(id);
      if (!old) {
        item.el.animate({ opacity: [0, 1] }, { duration: SWAP * 1000, easing: 'ease-out' });
        continue;
      }
      const from = drawn(old);
      const x = { offset: from.x.offset + old.left - item.left, velocity: from.x.velocity };
      const y = { offset: from.y.offset + old.top - item.top, velocity: from.y.velocity };
      old.move?.animation.cancel();
      if (Math.abs(x.offset) < 0.5 && Math.abs(y.offset) < 0.5) continue;
      const frames = Array.from({ length: FRAMES }, (_, i) => {
        const seconds = (i / FRAMES) * MOVE;
        return `translate(${spring(x, seconds).offset.toFixed(2)}px, ${spring(y, seconds).offset.toFixed(2)}px)`;
      });
      const animation = item.el.animate({ transform: [...frames, 'none'] }, { duration: MOVE * 1000 });
      animation.startTime = now;
      item.move = { x, y, started: now, animation };
    }

    if (!fadeOut) return;
    for (const [id, old] of before) {
      if (after.has(id)) continue;
      const from = drawn(old);
      const ghost = old.el.cloneNode(true) as HTMLElement;
      ghost.removeAttribute('data-move');
      ghost.removeAttribute('data-link');
      ghost.setAttribute('aria-hidden', 'true');
      Object.assign(ghost.style, {
        position: 'absolute',
        margin: '0',
        left: `${old.left + from.x.offset}px`,
        top: `${old.top + from.y.offset}px`,
        pointerEvents: 'none',
        userSelect: 'none',
      });
      root.append(ghost);
      const remove = () => {
        ghost.remove();
      };
      ghost.animate({ opacity: [1, 0] }, { duration: SWAP * 1000, easing: 'ease-out', fill: 'forwards' }).finished.then(remove, remove);
    }
  }, [container, version, fadeOut]);
}
