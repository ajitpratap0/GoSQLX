'use client';

import { useEffect, type RefObject } from 'react';

/**
 * Pointing at, tapping or focusing an element with `data-link="<id>"` marks every
 * element in the container that has the same id with `data-linked` (styled in motion.css).
 */
export function useLinkedHighlight(container: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const root = container.current;
    if (!root) return;

    let marked: string | undefined;
    // `pointermove`, not `pointerover`: that also fires when a word slides under a resting pointer.
    const mark = (event: Event) => {
      const source = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-link]') : null;
      const id = source?.dataset.link;
      if (id === marked) return;
      marked = id;
      root.querySelectorAll<HTMLElement>('[data-link]').forEach((el) => {
        el.toggleAttribute('data-linked', id !== undefined && el.dataset.link === id);
      });
    };
    const clear = () => {
      marked = undefined;
      root.querySelectorAll('[data-linked]').forEach((el) => {
        el.removeAttribute('data-linked');
      });
    };

    const starts = ['pointermove', 'pointerdown', 'focusin'];
    starts.forEach((name) => {
      root.addEventListener(name, mark);
    });
    root.addEventListener('pointerleave', clear);
    root.addEventListener('focusout', clear);
    return () => {
      starts.forEach((name) => {
        root.removeEventListener(name, mark);
      });
      root.removeEventListener('pointerleave', clear);
      root.removeEventListener('focusout', clear);
    };
  }, [container]);
}
